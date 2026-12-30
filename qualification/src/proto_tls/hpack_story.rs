//! Decodes HPACK blocks of other encoders, then sends the same fields through both codecs.
//!
//! Each line of the input is one command:
//!   story                 start with new codecs
//!   resize SIZE           change the table size of the encoder
//!   field NAME VALUE      add a field to the next block, in hexadecimal digits
//!   block WIRE            decode a foreign block, or skip that if WIRE is empty; do the round trip
//! Each block prints its encoded round trip in hexadecimal digits and either "ok" or the mismatch.

use nexora_proto::{BytesMut, HpackDecoder, HpackEncoder};

use super::records::{Outcome, as_word, from_hex, to_hex, usage};

type Field = (String, String);

struct Story {
    foreign: HpackDecoder,
    encoder: HpackEncoder,
    own: HpackDecoder,
    expected: Vec<Field>,
}

fn compare(decoder: &mut HpackDecoder, block: &[u8], expected: &[Field]) -> Option<String> {
    match decoder.decode(block) {
        Err(error) => Some(as_word(&error.to_string())),
        Ok(fields) if fields.len() != expected.len() => Some("field_count".into()),
        Ok(fields) => fields
            .iter()
            .zip(expected)
            .position(|(field, wanted)| field != wanted)
            .map(|index| format!("field_{index}")),
    }
}

fn text(hex: &str) -> Outcome<String> {
    String::from_utf8(from_hex(hex)?).map_err(|_| usage("a field is not UTF-8"))
}

impl Story {
    fn new() -> Self {
        Self {
            foreign: HpackDecoder::default(),
            encoder: HpackEncoder::default(),
            own: HpackDecoder::default(),
            expected: Vec::new(),
        }
    }

    fn finish_block(&mut self, wire: &str) -> Outcome<String> {
        let expected = std::mem::take(&mut self.expected);
        let wire = from_hex(wire)?;
        let mut mismatches = Vec::new();
        if !wire.is_empty() {
            mismatches.extend(
                compare(&mut self.foreign, &wire, &expected)
                    .map(|mismatch| format!("foreign_block:{mismatch}")),
            );
        }
        let mut block = BytesMut::new();
        self.encoder.encode(&expected, &mut block);
        mismatches.extend(
            compare(&mut self.own, &block, &expected)
                .map(|mismatch| format!("round_trip:{mismatch}")),
        );
        let verdict = if mismatches.is_empty() {
            "ok".to_owned()
        } else {
            mismatches.join(",")
        };
        Ok(format!("{} {verdict}", to_hex(&block)))
    }
}

/// Runs every command and returns one record for each block.
pub fn run_commands(input: &str) -> Outcome<Vec<String>> {
    let mut story = None;
    let mut records = Vec::new();
    for line in input.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match (words.as_slice(), &mut story) {
            (["story"], _) => story = Some(Story::new()),
            (["resize", size], Some(story)) => {
                let size = size.parse().map_err(|_| usage("invalid table size"))?;
                story.encoder.set_max_table_size(size);
            }
            (["field", name, value], Some(story)) => {
                story.expected.push((text(name)?, text(value)?));
            }
            (["block", wire], Some(story)) => records.push(story.finish_block(wire)?),
            _ => return Err(usage(format!("invalid command {line:.80}"))),
        }
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_a_foreign_block_with_other_fields() -> Outcome<()> {
        let status =
            |value: &str| format!("field {} {}", to_hex(b":status"), to_hex(value.as_bytes()));
        let run = |value: &str| run_commands(&format!("story\n{}\nblock 88\n", status(value)));
        assert_eq!(run("200")?, ["88 ok"]);
        assert_eq!(run("204")?, ["89 foreign_block:field_0"]);
        assert!(run_commands("block 88").is_err());
        Ok(())
    }
}
