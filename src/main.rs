mod patterns;
mod processor;

use std::io::{self, BufRead, BufWriter, Write};

use processor::Processor;

const BUF_SIZE: usize = 64 * 1024;

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();

    let mut reader = io::BufReader::with_capacity(BUF_SIZE, stdin.lock());
    let mut out = BufWriter::with_capacity(BUF_SIZE, stdout.lock());

    let mut processor = Processor::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }

        // Separate content from line ending so we can reattach it after processing
        let trimmed = line.trim_end_matches(['\n', '\r']);
        let ending = &line[trimmed.len()..];

        let result = processor.process_line(trimmed);
        out.write_all(result.as_bytes())?;
        out.write_all(ending.as_bytes())?;
    }

    out.flush()?;
    Ok(())
}
