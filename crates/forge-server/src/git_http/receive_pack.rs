//! Smart HTTP `git-receive-pack` pkt-line request parser and `report-status` encoder.

use std::fmt::Write as _;

use forge_core::push::RefUpdate;

const MAX_SIDEBAND_DATA: usize = 65515;

#[derive(Default, Debug, Clone, Eq, PartialEq)]
pub(super) struct ReceivePackCapabilities {
    pub report_status: bool,
    pub report_status_v2: bool,
    pub side_band_64k: bool,
    pub atomic: bool,
    pub push_options: bool,
    pub quiet: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct ReceivePackRequest<'a> {
    pub updates: Vec<RefUpdate>,
    pub capabilities: ReceivePackCapabilities,
    pub push_options: Vec<String>,
    pub pack: &'a [u8],
}

pub(super) fn parse_receive_pack_request(
    body: &[u8],
) -> Result<ReceivePackRequest<'_>, &'static str> {
    let mut cursor = body;
    let mut updates = Vec::new();
    let mut capabilities = ReceivePackCapabilities::default();
    let mut first_line = true;

    while let Some(pkt) = read_pkt_line(&mut cursor)? {
        let (cmd_bytes, cap_bytes) = if first_line {
            first_line = false;
            match pkt.iter().position(|&b| b == 0) {
                Some(nul) => (&pkt[..nul], Some(&pkt[nul + 1..])),
                None => (pkt, None),
            }
        } else {
            (pkt, None)
        };

        if let Some(caps) = cap_bytes {
            let caps_str = std::str::from_utf8(caps)
                .map_err(|_| "invalid UTF-8 in receive-pack capabilities")?;
            for cap in caps_str.trim_end_matches('\n').split_ascii_whitespace() {
                match cap {
                    "report-status" => capabilities.report_status = true,
                    "report-status-v2" => capabilities.report_status_v2 = true,
                    "side-band-64k" => capabilities.side_band_64k = true,
                    "atomic" => capabilities.atomic = true,
                    "push-options" => capabilities.push_options = true,
                    "quiet" => capabilities.quiet = true,
                    _ => {}
                }
            }
        }

        let cmd_str = std::str::from_utf8(cmd_bytes)
            .map_err(|_| "invalid UTF-8 in receive-pack command")?
            .trim_end_matches('\n');
        let mut parts = cmd_str.split(' ');
        let (Some(old), Some(new), Some(ref_name), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("malformed receive-pack ref command");
        };
        if !is_valid_oid(old) || !is_valid_oid(new) || old.len() != new.len() || ref_name.is_empty()
        {
            return Err("invalid object ID or ref name in receive-pack command");
        }
        updates.push(RefUpdate {
            name: ref_name.to_owned(),
            expected: (!is_zero_oid(old)).then(|| old.to_owned()),
            new: (!is_zero_oid(new)).then(|| new.to_owned()),
        });
    }

    let mut push_options = Vec::new();
    if capabilities.push_options && !cursor.is_empty() {
        while let Some(pkt) = read_pkt_line(&mut cursor)? {
            let opt = std::str::from_utf8(pkt)
                .map_err(|_| "invalid UTF-8 in push option")?
                .trim_end_matches('\n')
                .to_owned();
            push_options.push(opt);
        }
    }

    Ok(ReceivePackRequest {
        updates,
        capabilities,
        push_options,
        pack: cursor,
    })
}

pub(super) fn encode_report_status(
    capabilities: &ReceivePackCapabilities,
    unpack_status: &str,
    ref_statuses: &[(&str, Result<(), &str>)],
    remote_messages: &[&str],
) -> Vec<u8> {
    if !capabilities.report_status && !capabilities.report_status_v2 {
        return Vec::new();
    }

    let mut inner = Vec::new();
    write_pkt_line(
        &mut inner,
        format!("unpack {}\n", sanitize_line(unpack_status)).as_bytes(),
    );
    for (ref_name, status) in ref_statuses {
        match status {
            Ok(()) => write_pkt_line(&mut inner, format!("ok {ref_name}\n").as_bytes()),
            Err(reason) => write_pkt_line(
                &mut inner,
                format!("ng {ref_name} {}\n", sanitize_line(reason)).as_bytes(),
            ),
        }
    }
    inner.extend_from_slice(b"0000");

    if !capabilities.side_band_64k {
        return inner;
    }

    let mut outer = Vec::new();
    if !capabilities.quiet {
        for message in remote_messages {
            let line = format!("{}\n", sanitize_line(message));
            write_sideband(&mut outer, 2, line.as_bytes());
        }
    }
    write_sideband(&mut outer, 1, &inner);
    outer.extend_from_slice(b"0000");
    outer
}

fn read_pkt_line<'a>(cursor: &mut &'a [u8]) -> Result<Option<&'a [u8]>, &'static str> {
    if cursor.len() < 4 {
        return Err("truncated pkt-line header");
    }
    let header = std::str::from_utf8(&cursor[..4]).map_err(|_| "non-UTF-8 pkt-line header")?;
    if !header.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hex in pkt-line header");
    }
    let len = usize::from_str_radix(header, 16).map_err(|_| "invalid pkt-line length")?;
    if len == 0 {
        *cursor = &cursor[4..];
        return Ok(None);
    }
    if len < 4 || len > cursor.len() {
        return Err("pkt-line length out of bounds");
    }
    let payload = &cursor[4..len];
    *cursor = &cursor[len..];
    Ok(Some(payload))
}

fn write_pkt_line(out: &mut Vec<u8>, payload: &[u8]) {
    let total = payload.len() + 4;
    let mut header = String::with_capacity(4);
    let _ = write!(&mut header, "{total:04x}");
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
}

fn write_sideband(out: &mut Vec<u8>, channel: u8, data: &[u8]) {
    for chunk in data.chunks(MAX_SIDEBAND_DATA) {
        let total = chunk.len() + 5;
        let mut header = String::with_capacity(4);
        let _ = write!(&mut header, "{total:04x}");
        out.extend_from_slice(header.as_bytes());
        out.push(channel);
        out.extend_from_slice(chunk);
    }
}

fn sanitize_line(input: &str) -> String {
    input
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect()
}

fn is_valid_oid(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64)
        && oid
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn is_zero_oid(oid: &str) -> bool {
    oid.bytes().all(|b| b == b'0')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands_capabilities_push_options_and_pack() {
        let zero = "0".repeat(40);
        let commit = "a".repeat(40);
        let mut body = Vec::new();
        write_pkt_line(
            &mut body,
            format!(
                "{zero} {commit} refs/heads/main\0report-status side-band-64k atomic push-options\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(b"0000");
        write_pkt_line(&mut body, b"override-reason=hotfix\n");
        body.extend_from_slice(b"0000");
        body.extend_from_slice(b"PACKtest");

        let parsed = parse_receive_pack_request(&body).unwrap();
        assert_eq!(parsed.updates.len(), 1);
        assert_eq!(parsed.updates[0].name, "refs/heads/main");
        assert_eq!(parsed.updates[0].expected, None);
        assert_eq!(parsed.updates[0].new.as_deref(), Some(commit.as_str()));
        assert!(parsed.capabilities.report_status);
        assert!(parsed.capabilities.side_band_64k);
        assert!(parsed.capabilities.atomic);
        assert!(parsed.capabilities.push_options);
        assert_eq!(parsed.push_options, vec!["override-reason=hotfix"]);
        assert_eq!(parsed.pack, b"PACKtest");
    }

    #[test]
    fn encodes_plain_and_sideband_report_status() {
        let plain_caps = ReceivePackCapabilities {
            report_status: true,
            ..Default::default()
        };
        let plain = encode_report_status(
            &plain_caps,
            "ok",
            &[("refs/heads/main", Err("refused by rule 'protect-main'"))],
            &[],
        );
        let plain_str = std::str::from_utf8(&plain).unwrap();
        assert!(plain_str.contains("unpack ok\n"));
        assert!(plain_str.contains("ng refs/heads/main refused by rule 'protect-main'\n"));
        assert!(plain_str.ends_with("0000"));

        let sb_caps = ReceivePackCapabilities {
            report_status: true,
            side_band_64k: true,
            ..Default::default()
        };
        let sb = encode_report_status(&sb_caps, "ok", &[("refs/heads/main", Ok(()))], &["hello"]);
        assert!(sb.ends_with(b"0000"));
        assert!(sb.windows(1).any(|w| w == [1]));
        assert!(sb.windows(1).any(|w| w == [2]));
    }
}
