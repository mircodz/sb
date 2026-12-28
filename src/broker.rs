use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::{Method, Url, blocking::Client, redirect};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audit::Audit;
use crate::network::Rules;

const CHANNEL: i32 = 3;
const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 8 * 1024 * 1024;

#[derive(clap::Args)]
pub struct RequestArgs {
    /// Canonical HTTP or HTTPS URL
    url: String,
    #[arg(long, default_value = "GET")]
    method: String,
    /// Read the request body from stdin (up to 8 MiB)
    #[arg(long)]
    stdin: bool,
    /// Send a framed gRPC request over HTTP/2
    #[arg(long)]
    grpc: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    url: String,
    method: String,
    grpc: bool,
}

pub fn attach(child: &mut Command, broker: Option<&UnixStream>) -> io::Result<()> {
    if let Some(socket) = broker {
        let fd = socket.as_raw_fd();
        // SAFETY: only async-signal-safe descriptor operations between fork and exec.
        // The caller keeps the socket open through spawn. Never clear CLOEXEC in the parent.
        unsafe {
            child.pre_exec(move || {
                if libc::dup2(fd, CHANNEL) < 0 || libc::fcntl(CHANNEL, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    Ok(())
}

fn channel() -> io::Result<UnixStream> {
    // SAFETY: duplicate the inherited descriptor so the stream owns only the new fd.
    let fd = unsafe { libc::fcntl(CHANNEL, libc::F_DUPFD_CLOEXEC, 4) };
    if fd < 0 {
        return Err(io::Error::other("no inherited request broker"));
    }
    let socket = unsafe { UnixStream::from_raw_fd(fd) };
    socket.peer_addr()?;
    Ok(socket)
}

pub struct Broker {
    worker: Child,
    pub channel: UnixStream,
}

impl Broker {
    pub fn start(rules: &Rules, log: &Audit) -> io::Result<Self> {
        let (mut channel, server) = UnixStream::pair()?;
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg("__broker")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(log.output()?);
        attach(&mut cmd, Some(&server))?;
        let mut worker = cmd.spawn()?;
        drop(server);
        // Only this separate control pipe carries policy; the sandbox cannot write to it.
        let init = (|| -> io::Result<()> {
            let control = worker.stdin.as_mut().unwrap();
            send(control, &serde_json::to_vec(&(rules, log.id()))?, MAX_BODY)?;
            channel.set_read_timeout(Some(Duration::from_secs(10)))?;
            let mut ready = [0];
            channel.read_exact(&mut ready)?;
            if ready != [1] {
                return Err(io::Error::other("broker not ready"));
            }
            channel.set_read_timeout(None)
        })();
        if let Err(err) = init {
            let _ = worker.kill();
            let _ = worker.wait();
            return Err(err);
        }
        Ok(Self { worker, channel })
    }

    pub fn finish(mut self) -> io::Result<()> {
        drop(self.worker.stdin.take());
        if !self.worker.wait()?.success() {
            return Err(io::Error::other("broker failed"));
        }
        Ok(())
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        drop(self.worker.stdin.take());
        let _ = self.worker.wait();
    }
}

fn send(out: &mut impl Write, bytes: &[u8], limit: usize) -> io::Result<()> {
    if bytes.len() > limit {
        return Err(io::Error::other("broker frame too large"));
    }
    out.write_all(&(bytes.len() as u32).to_be_bytes())?;
    out.write_all(bytes)
}

fn receive(input: &mut impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut size = [0; 4];
    input.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > limit {
        return Err(io::Error::other("broker frame too large"));
    }
    let mut bytes = vec![0; size];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn bounded(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(MAX_BODY as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BODY {
        return Err(io::Error::other("body exceeds 8 MiB"));
    }
    Ok(bytes)
}

pub fn request(args: &RequestArgs) -> io::Result<()> {
    let mut socket = channel()?;
    let body = if args.stdin {
        bounded(io::stdin())?
    } else {
        Vec::new()
    };
    let head = Head {
        url: args.url.clone(),
        method: args.method.clone(),
        grpc: args.grpc,
    };
    send(&mut socket, &serde_json::to_vec(&head)?, MAX_HEAD)?;
    send(&mut socket, &body, MAX_BODY)?;
    let mut status = [0; 2];
    socket.read_exact(&mut status)?;
    let data = receive(&mut socket, MAX_BODY)?;
    match u16::from_be_bytes(status) {
        0 => Err(io::Error::other("broker denied request")),
        1 => Err(io::Error::other("broker upstream failed")),
        200..=299 => io::stdout().write_all(&data),
        code => Err(io::Error::other(format!("HTTP {code}"))),
    }
}

fn target(head: &Head, rules: &Rules) -> io::Result<(Url, Vec<std::net::SocketAddr>)> {
    let url = Url::parse(&head.url).map_err(io::Error::other)?;
    // Reject normalized dot segments and ambiguous authority/path spellings.
    if url.as_str() != head.url
        && !(url.path() == "/" && url.as_str().strip_suffix('/') == Some(&head.url))
    {
        return Err(io::Error::other("noncanonical URL"));
    }
    if head.grpc && (head.method != "POST" || url.scheme() != "https") {
        return Err(io::Error::other("gRPC requires HTTPS POST"));
    }
    let ips = rules.authorize(&url, &head.method, head.grpc)?;
    if ips.is_empty() {
        return Err(io::Error::other("no permitted addresses"));
    }
    Ok((url, ips))
}

fn fetch(
    url: Url,
    addrs: &[std::net::SocketAddr],
    head: &Head,
    body: Vec<u8>,
) -> io::Result<(u16, std::net::SocketAddr, Vec<u8>)> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(5));
    if let Some(name) = url.domain() {
        builder = builder.resolve_to_addrs(name, addrs);
    }
    let client = builder.build().map_err(io::Error::other)?;
    let method = Method::from_bytes(head.method.as_bytes()).map_err(io::Error::other)?;
    let mut request = client.request(method, url).body(body);
    if head.grpc {
        request = request
            .version(reqwest::Version::HTTP_2)
            .header("content-type", "application/grpc")
            .header("te", "trailers");
    }
    let response = request.send().map_err(io::Error::other)?;
    let peer = response
        .remote_addr()
        .filter(|addr| addrs.contains(addr))
        .ok_or_else(|| io::Error::other("unexpected peer"))?;
    Ok((response.status().as_u16(), peer, bounded(response)?))
}

#[derive(Default, Serialize)]
struct Totals {
    allowed: u64,
    denied: u64,
    completed: u64,
    upstream_errors: u64,
    request_bytes: u64,
    response_bytes: u64,
}

pub fn worker() -> io::Result<()> {
    let mut socket = channel()?;
    let mut control = io::stdin();
    let (rules, id): (Rules, String) = serde_json::from_slice(&receive(&mut control, MAX_BODY)?)?;
    let audit = Arc::new(Audit::worker(id));
    let counts = Arc::new(Mutex::new(Totals::default()));
    // The launcher's pipe closes even on cancellation, independently of any
    // descendants that might keep the data socket open or stall a request.
    let final_counts = counts.clone();
    let final_log = audit.clone();
    std::thread::spawn(move || {
        let _ = control.read(&mut [0]);
        let summary = final_log.event("summary", json!(*final_counts.lock().unwrap()));
        std::process::exit(if summary.is_ok() { 0 } else { 125 });
    });
    socket.write_all(&[1])?;
    loop {
        let head: Head = serde_json::from_slice(&receive(&mut socket, MAX_HEAD)?)?;
        let body = receive(&mut socket, MAX_BODY)?;
        let start = Instant::now();
        let (status, data) = match target(&head, &rules) {
            Err(_) => {
                counts.lock().unwrap().denied += 1;
                audit.event("decision", json!({"allowed":false}))?;
                (0u16, vec![])
            }
            Ok((url, addrs)) => {
                let size = body.len();
                audit.event(
                    "decision",
                    json!({
                        "allowed": true,
                        "method": head.method,
                        "grpc": head.grpc,
                        "host": url.host_str(),
                        "port": url.port_or_known_default()
                    }),
                )?;
                if url.domain().is_some() {
                    audit.event("dns", json!({"host":url.host_str(),"addresses":addrs}))?;
                }
                counts.lock().unwrap().allowed += 1;
                let response = fetch(url, &addrs, &head, body);
                let mut stats = counts.lock().unwrap();
                let (code, peer, data) = match response {
                    Ok((code, peer, data)) => {
                        stats.completed += 1;
                        (Some(code), Some(peer), data)
                    }
                    Err(_) => {
                        stats.upstream_errors += 1;
                        (None, None, vec![])
                    }
                };
                stats.request_bytes += size as u64;
                stats.response_bytes += data.len() as u64;
                audit.event(
                    "flow",
                    json!({
                        "status": code,
                        "peer": peer,
                        "request_bytes": size,
                        "response_bytes": data.len(),
                        "elapsed_ms": start.elapsed().as_millis()
                    }),
                )?;
                (code.unwrap_or(1), data)
            }
        };
        socket.write_all(&status.to_be_bytes())?;
        send(&mut socket, &data, MAX_BODY)?;
    }
}
