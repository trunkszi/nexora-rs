//! Command lines, errors and the text records that the drivers exchange with their runners.

use std::{collections::HashMap, io::Write, process::ExitCode};

use nexora_proto::ProtoError;

/// Why a driver stopped.
#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    #[error("usage: {0}")]
    Usage(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Proto(#[from] ProtoError),
    #[error("{0}")]
    Sdk(#[from] nexora::Error),
    #[error("{0}")]
    Failed(String),
}

pub type Outcome<T> = Result<T, DriverError>;

pub fn usage(reason: impl Into<String>) -> DriverError {
    DriverError::Usage(reason.into())
}

pub fn failed(reason: impl Into<String>) -> DriverError {
    DriverError::Failed(reason.into())
}

/// Options of the form `--name value`, and flags without a value.
#[derive(Debug, Default)]
pub struct Options {
    values: HashMap<String, String>,
}

impl Options {
    /// Accepts only the listed names, so a misspelled mutant cannot pass as the unmodified driver.
    pub fn parse(
        arguments: impl IntoIterator<Item = String>,
        valued: &[&str],
        flags: &[&str],
    ) -> Outcome<Self> {
        let mut values = HashMap::new();
        let mut arguments = arguments.into_iter();
        while let Some(name) = arguments.next() {
            let value = if flags.contains(&name.as_str()) {
                String::new()
            } else if valued.contains(&name.as_str()) {
                arguments
                    .next()
                    .ok_or_else(|| usage(format!("{name} needs a value")))?
            } else {
                return Err(usage(format!("unknown option {name}")));
            };
            if values.insert(name.clone(), value).is_some() {
                return Err(usage(format!("{name} is repeated")));
            }
        }
        Ok(Self { values })
    }

    pub fn has(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    pub fn text(&self, name: &str) -> Outcome<&str> {
        self.get(name)
            .ok_or_else(|| usage(format!("{name} is missing")))
    }

    pub fn port(&self) -> Outcome<u16> {
        self.text("--port")?
            .parse()
            .map_err(|_| usage("--port is not a port number"))
    }
}

/// Runs a driver with its command line. An error ends the process with status 2.
pub fn run(program: impl FnOnce(Vec<String>) -> Outcome<ExitCode>) -> ExitCode {
    match program(std::env::args().skip(1).collect()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

/// Prints one record at once, because the runner may wait for it.
pub fn print_record(record: &str) -> Outcome<()> {
    let mut output = std::io::stdout().lock();
    writeln!(output, "{record}")?;
    output.flush()?;
    Ok(())
}

/// Runs the commands of the file that the only argument names, and prints their records.
pub fn replay(
    arguments: &[String],
    run_commands: impl FnOnce(&str) -> Outcome<Vec<String>>,
) -> Outcome<ExitCode> {
    let [path] = arguments else {
        return Err(usage("the only argument is the command file"));
    };
    let records = run_commands(&std::fs::read_to_string(path)?)?;
    if records.is_empty() {
        return Err(failed("the file contains no work"));
    }
    print_record(&records.join("\n"))?;
    Ok(ExitCode::SUCCESS)
}

pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    text
}

pub fn from_hex(text: &str) -> Outcome<Vec<u8>> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let bytes: Option<Vec<u8>> = pairs
        .iter()
        .map(|&[high, low]| u8::try_from(digit(high)? * 16 + digit(low)?).ok())
        .collect();
    bytes
        .filter(|_| rest.is_empty())
        .ok_or_else(|| usage("invalid hexadecimal digits"))
}

/// A message as one word of a record.
pub fn as_word(message: &str) -> String {
    message.replace(char::is_whitespace, "_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip_and_rejection() -> Outcome<()> {
        assert_eq!(from_hex(&to_hex(&[0, 0x7f, 0xff]))?, [0, 0x7f, 0xff]);
        assert!(from_hex("")?.is_empty());
        assert!(from_hex("0").is_err() && from_hex("0g").is_err());
        Ok(())
    }

    #[test]
    fn options_reject_unknown_and_repeated_names() -> Outcome<()> {
        let parse = |line: &str| {
            Options::parse(
                line.split_whitespace().map(String::from),
                &["--port"],
                &["--flag"],
            )
        };
        let options = parse("--flag --port 80")?;
        assert!(options.has("--flag") && options.port()? == 80);
        for line in ["--flags", "--port", "--port 1 --port 2"] {
            assert!(parse(line).is_err(), "{line}");
        }
        Ok(())
    }
}
