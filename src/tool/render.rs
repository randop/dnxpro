//! Output rendering (plan section 6, `tool/render.rs`): plain and
//! pseudo-table output. Deterministic order everywhere (BTreeMaps,
//! sorted slices); `print_stdout` lives only in this file (AGENTS.md
//! logging override).

#![expect(
    clippy::print_stdout,
    reason = "the CLI is the one place stdout is the interface"
)]

use std::io::Write;

/// One output row.
pub struct Row {
    /// Column headers.
    pub cells: Vec<String>,
}

/// Prints a header plus rows in fixed columns.
///
/// # Errors
/// Returns the io error when stdout cannot be written.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (idx, cell) in row.iter().enumerate() {
            widths[idx] = widths[idx].max(cell.len());
        }
    }
    writeln_header(&mut out, headers, &widths)?;
    for row in rows {
        let mut line = String::new();
        for (idx, cell) in row.iter().enumerate() {
            line.push_str(&format!("{:<width$}  ", cell, width = widths[idx]));
        }
        writeln!(out, "{}", line.trim_end())?;
    }
    Ok(())
}

/// Prints key: value lines.
///
/// # Errors
/// Returns the io error when stdout cannot be written.
pub fn fields(pairs: &[(&str, String)]) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    for (key, value) in pairs {
        writeln!(out, "{key:18} {value}")?;
    }
    Ok(())
}

/// Prints one line.
///
/// # Errors
/// Returns the io error when stdout cannot be written.
pub fn line(text: &str) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{text}")
}

fn writeln_header(
    out: &mut std::io::StdoutLock<'static>,
    headers: &[&str],
    widths: &[usize],
) -> std::io::Result<()> {
    let mut line = String::new();
    for (idx, header) in headers.iter().enumerate() {
        line.push_str(&format!("{:<width$}  ", header, width = widths[idx]));
    }
    writeln!(out, "{}", line.trim_end())?;
    let mut dashes = String::new();
    for width in widths {
        dashes.push_str(&"-".repeat(*width));
        dashes.push_str("  ");
    }
    writeln!(out, "{}", dashes.trim_end())?;
    Ok(())
}

impl Row {
    /// A row from cells.
    #[must_use]
    pub fn new(cells: Vec<String>) -> Self {
        Row { cells }
    }
}

/// Formatter for record rdata by type.
#[must_use]
pub fn render_rdata(rtype: u32, rdata: &[u8]) -> String {
    match rtype {
        1 if rdata.len() == 4 => format!("{}.{}.{}.{}", rdata[0], rdata[1], rdata[2], rdata[3]),
        28 if rdata.len() == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            std::net::Ipv6Addr::from(octets).to_string()
        }
        _ => format!("{} bytes", rdata.len()),
    }
}

/// Type name for an RR type number.
#[must_use]
pub fn rtype_name(rtype: u32) -> &'static str {
    match rtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        41 => "OPT",
        255 => "ANY",
        _ => "TYPE",
    }
}
