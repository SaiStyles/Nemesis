use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

struct HttpCliOpts {
    method: Option<String>,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    output_file: Option<String>,
    fail_on_error: bool,
    silent: bool,
    show_error: bool,
    include_headers: bool,
    head_only: bool,
    write_out: Option<String>,
    timeout_secs: u64,
    url: String,
}

fn print_usage() {
    eprintln!(
        "Usage: nemesis-http [OPTIONS] <http://host[:port]/path>\n\
         Built-in HTTP/1.1 client inside Nemesis microVMs (curl-compatible subset).\n\
         Options:\n\
           -X, --request <METHOD>        HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD)\n\
           -H, --header <NAME: VALUE>    Add request header (repeatable)\n\
           -d, --data <BODY|@FILE>       Send request body (implies POST if -X omitted)\n\
               --data-binary <BODY|@FILE> Send exact binary bytes (or @file)\n\
           -T, --upload-file <FILE>      Upload file bytes via PUT\n\
           -o, --output <FILE>           Write response body to file\n\
           -f, --fail                    Exit 22 on HTTP status >= 400\n\
           -s, --silent                  Quiet progress (accepted for curl compatibility)\n\
           -S, --show-error              Show errors even with -s\n\
           -i, --include                 Include response status + headers in output\n\
           -I, --head                    Send HEAD request and include headers\n\
           -w, --write-out <FMT>         Print format after transfer (supports %{{http_code}})\n\
               --max-time <SECS>         Socket connect/read/write timeout (default 15)"
    );
}

fn load_data_arg(val: &str) -> Result<Vec<u8>, String> {
    if let Some(path) = val.strip_prefix('@') {
        if path == "-" {
            let mut buf = Vec::new();
            io::stdin()
                .read_to_end(&mut buf)
                .map_err(|e| format!("failed reading stdin: {e}"))?;
            Ok(buf)
        } else {
            fs::read(path).map_err(|e| format!("failed reading data file {path:?}: {e}"))
        }
    } else {
        Ok(val.as_bytes().to_vec())
    }
}

fn parse_cli_args(args: &[String]) -> Result<HttpCliOpts, String> {
    let mut method: Option<String> = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut body: Option<Vec<u8>> = None;
    let mut output_file: Option<String> = None;
    let mut fail_on_error = false;
    let mut silent = false;
    let mut show_error = false;
    let mut include_headers = false;
    let mut head_only = false;
    let mut write_out: Option<String> = None;
    let mut timeout_secs: u64 = 15;
    let mut url: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--help" || a == "-h" {
            print_usage();
            std::process::exit(0);
        }
        let next_val = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match a.as_str() {
            "-X" | "--request" => {
                method = Some(next_val(&mut i, a)?.to_ascii_uppercase());
            }
            "-H" | "--header" => {
                let raw = next_val(&mut i, a)?;
                if let Some((k, v)) = raw.split_once(':') {
                    headers.push((k.trim().to_string(), v.trim().to_string()));
                } else {
                    return Err(format!("invalid header {raw:?} (expected 'Name: Value')"));
                }
            }
            "-d" | "--data" | "--data-binary" | "--data-raw" => {
                let raw = next_val(&mut i, a)?;
                let bytes = if a == "--data-raw" {
                    raw.into_bytes()
                } else {
                    load_data_arg(&raw)?
                };
                body = Some(bytes);
                if method.is_none() {
                    method = Some("POST".to_string());
                }
            }
            "-T" | "--upload-file" => {
                let path = next_val(&mut i, a)?;
                let bytes = fs::read(&path)
                    .map_err(|e| format!("failed reading upload file {path:?}: {e}"))?;
                body = Some(bytes);
                if method.is_none() {
                    method = Some("PUT".to_string());
                }
            }
            "-o" | "--output" => {
                output_file = Some(next_val(&mut i, a)?);
            }
            "-f" | "--fail" => fail_on_error = true,
            "-s" | "--silent" => silent = true,
            "-S" | "--show-error" => show_error = true,
            "-i" | "--include" => include_headers = true,
            "-I" | "--head" => {
                head_only = true;
                include_headers = true;
                if method.is_none() {
                    method = Some("HEAD".to_string());
                }
            }
            "-w" | "--write-out" => {
                write_out = Some(next_val(&mut i, a)?);
            }
            "--max-time" | "-m" => {
                let v = next_val(&mut i, a)?;
                timeout_secs = v
                    .parse::<f64>()
                    .map(|f| f.ceil().max(1.0) as u64)
                    .map_err(|_| format!("invalid --max-time value: {v:?}"))?;
            }
            s if s.starts_with('-') && !s.starts_with("--") && s.len() > 2 => {
                // Support combined short flags like `-fsS`, `-sS`, `-fi`, `-sf`.
                for ch in s[1..].chars() {
                    match ch {
                        'f' => fail_on_error = true,
                        's' => silent = true,
                        'S' => show_error = true,
                        'i' => include_headers = true,
                        'I' => {
                            head_only = true;
                            include_headers = true;
                            if method.is_none() {
                                method = Some("HEAD".to_string());
                            }
                        }
                        other => return Err(format!("unsupported short flag -{other} in {s}")),
                    }
                }
            }
            s if s.starts_with('-') => {
                return Err(format!("unsupported option: {s}"));
            }
            pos => {
                if url.is_some() {
                    return Err(format!("unexpected extra positional argument: {pos}"));
                }
                url = Some(pos.to_string());
            }
        }
        i += 1;
    }

    let url = url.ok_or_else(|| "missing URL argument".to_string())?;
    Ok(HttpCliOpts {
        method,
        headers,
        body,
        output_file,
        fail_on_error,
        silent,
        show_error,
        include_headers,
        head_only,
        write_out,
        timeout_secs,
        url,
    })
}

fn parse_http_url(url: &str) -> Result<(String, u16, String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("nemesis-http supports http:// URLs only (got {url:?})"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => match rest.find('?') {
            Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
            None => (rest, "/".to_string()),
        },
    };
    if authority.is_empty() {
        return Err(format!("empty host in URL {url:?}"));
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6, after)) = bracketed.split_once(']') else {
            return Err(format!("invalid IPv6 host in URL {url:?}"));
        };
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("invalid port {p:?} in URL {url:?}"))?
        } else {
            80
        };
        (format!("[{ipv6}]"), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("invalid port {p:?} in URL {url:?}"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };
    Ok((host, port, authority.to_string(), path))
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed reading chunk size: {e}"))?;
        if n == 0 {
            break;
        }
        let size_hex = line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunked hex size {size_hex:?}"))?;
        if size == 0 {
            // Drain trailing headers until empty line.
            loop {
                line.clear();
                let m = reader.read_line(&mut line).unwrap_or(0);
                if m == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            break;
        }
        let mut chunk = vec![0u8; size];
        reader
            .read_exact(&mut chunk)
            .map_err(|e| format!("truncated chunk body ({size} B): {e}"))?;
        out.extend_from_slice(&chunk);
        // Consume CRLF after chunk payload.
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(out)
}

fn execute_http(opts: &HttpCliOpts) -> Result<(u16, String, Vec<u8>), String> {
    let (host, port, host_header, path) = parse_http_url(&opts.url)?;
    let addr = format!("{host}:{port}");
    let timeout = Duration::from_secs(opts.timeout_secs.max(1));
    let mut stream = TcpStream::connect(&addr)
        .map_err(|e| format!("failed connecting to {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let method = opts
        .method
        .as_deref()
        .unwrap_or("GET");
    let body_bytes = opts.body.as_deref().unwrap_or(&[]);

    let has_header = |name: &str| {
        opts.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    };

    let mut req = Vec::with_capacity(256 + body_bytes.len());
    let _ = write!(req, "{method} {path} HTTP/1.1\r\n");
    if !has_header("host") {
        let _ = write!(req, "Host: {host_header}\r\n");
    }
    if !has_header("user-agent") {
        let _ = write!(req, "User-Agent: nemesis-http/1\r\n");
    }
    if !has_header("connection") {
        let _ = write!(req, "Connection: close\r\n");
    }
    if (!body_bytes.is_empty() || matches!(method, "POST" | "PUT" | "PATCH"))
        && !has_header("content-length")
    {
        let _ = write!(req, "Content-Length: {}\r\n", body_bytes.len());
    }
    for (k, v) in &opts.headers {
        let _ = write!(req, "{k}: {v}\r\n");
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(body_bytes);

    stream
        .write_all(&req)
        .map_err(|e| format!("failed writing HTTP request to {addr}: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("failed flushing HTTP request to {addr}: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader
        .read_line(&mut status_line)
        .map_err(|e| format!("failed reading HTTP status line from {addr}: {e}"))?;
    if n == 0 {
        return Err(format!("empty response (EOF) from {addr}"));
    }
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {:?}", status_line.trim()))?;

    let mut raw_headers = status_line.clone();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut hline = String::new();
        let hn = reader
            .read_line(&mut hline)
            .map_err(|e| format!("failed reading HTTP headers from {addr}: {e}"))?;
        if hn == 0 {
            break;
        }
        raw_headers.push_str(&hline);
        if hline == "\r\n" || hline == "\n" {
            break;
        }
        if let Some((k, v)) = hline.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(cl) = v.trim().parse::<usize>() {
                    content_length = Some(cl);
                }
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let resp_body = if opts.head_only
        || method == "HEAD"
        || matches!(status_code, 100..=199 | 204 | 304)
    {
        Vec::new()
    } else if chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(cl) = content_length {
        let mut buf = vec![0u8; cl];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("truncated HTTP body (expected {cl} B): {e}"))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed reading HTTP body: {e}"))?;
        buf
    };

    Ok((status_code, raw_headers, resp_body))
}

pub fn run_http_cli(args: &[String]) -> i32 {
    let opts = match parse_cli_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("nemesis-http: {e}");
            return 2;
        }
    };

    let (status, raw_headers, resp_body) = match execute_http(&opts) {
        Ok(r) => r,
        Err(e) => {
            if !opts.silent || opts.show_error {
                eprintln!("nemesis-http: {e}");
            }
            return 7;
        }
    };

    let failed = opts.fail_on_error && status >= 400;
    if !failed {
        if let Some(ref out_path) = opts.output_file {
            let res = File::create(out_path).and_then(|mut f| {
                if opts.include_headers {
                    f.write_all(raw_headers.as_bytes())?;
                }
                f.write_all(&resp_body)
            });
            if let Err(e) = res {
                eprintln!("nemesis-http: failed writing {out_path:?}: {e}");
                return 23;
            }
        } else {
            let mut stdout = io::stdout().lock();
            if opts.include_headers {
                let _ = stdout.write_all(raw_headers.as_bytes());
            }
            let _ = stdout.write_all(&resp_body);
            let _ = stdout.flush();
        }
    } else if !opts.silent || opts.show_error {
        let first_line = raw_headers.lines().next().unwrap_or("");
        eprintln!("nemesis-http: request failed with {first_line}");
    }

    if let Some(ref fmt) = opts.write_out {
        let rendered = fmt
            .replace("%{http_code}", &status.to_string())
            .replace("\\n", "\n");
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(rendered.as_bytes());
        let _ = stdout.flush();
    }

    if failed {
        22
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn http_client_handles_put_chunked_get_and_fail_on_404() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            for idx in 0..3 {
                let (mut s, _) = listener.accept().expect("accept");
                let mut rdr = BufReader::new(s.try_clone().unwrap());
                let mut req_line = String::new();
                rdr.read_line(&mut req_line).unwrap();
                let mut cl = 0usize;
                loop {
                    let mut h = String::new();
                    rdr.read_line(&mut h).unwrap();
                    if h == "\r\n" || h == "\n" || h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            cl = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; cl];
                if cl > 0 {
                    rdr.read_exact(&mut body).unwrap();
                }
                match idx {
                    0 => {
                        assert!(req_line.starts_with("PUT /upload.bin HTTP/1.1"));
                        assert_eq!(body, b"hello\0binary");
                        s.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
                            .unwrap();
                    }
                    1 => {
                        assert!(req_line.starts_with("GET /chunked HTTP/1.1"));
                        s.write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                        )
                        .unwrap();
                    }
                    _ => {
                        s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope")
                            .unwrap();
                    }
                }
            }
        });

        let tmp_in = std::env::temp_dir().join(format!("nemesis-http-in-{}.bin", std::process::id()));
        fs::write(&tmp_in, b"hello\0binary").unwrap();
        let opts_put = parse_cli_args(&[
            "-fsS".to_string(),
            "-X".to_string(),
            "PUT".to_string(),
            "--data-binary".to_string(),
            format!("@{}", tmp_in.display()),
            format!("http://127.0.0.1:{port}/upload.bin"),
        ])
        .unwrap();
        let (st0, _, b0) = execute_http(&opts_put).unwrap();
        assert_eq!(st0, 201);
        assert!(b0.is_empty());
        let _ = fs::remove_file(&tmp_in);

        let opts_get =
            parse_cli_args(&[format!("http://127.0.0.1:{port}/chunked")]).unwrap();
        let (st1, _, b1) = execute_http(&opts_get).unwrap();
        assert_eq!(st1, 200);
        assert_eq!(b1, b"hello world");

        let rc_404 = run_http_cli(&[
            "-fsS".to_string(),
            format!("http://127.0.0.1:{port}/missing"),
        ]);
        assert_eq!(rc_404, 22);

        srv.join().unwrap();
    }
}
