#![no_main]

use libfuzzer_sys::fuzz_target;
use warpgate_winrm_soap::{Limits, ParseError, clamp_max_envelope_size, parse_envelope};

// The first four bytes are the limit, the rest is a request.
fuzz_target!(|data: &[u8]| {
    let Some((limit, xml)) = data.split_at_checked(4) else {
        return;
    };
    let limit = u64::from(u32::from_le_bytes(limit.try_into().unwrap_or([0; 4])));
    let limits = Limits::default();
    let original = parse_envelope(xml, &limits);
    let clamped = clamp_max_envelope_size(xml, limit);

    if matches!(original, Err(ParseError::Duplicate("MaxEnvelopeSize"))) {
        assert!(matches!(
            clamped,
            Err(ParseError::Duplicate("MaxEnvelopeSize"))
        ));
    }
    // whatever way the number is written, the audit never reads a larger one than is forwarded
    if let (Ok(None), Ok(before)) = (&clamped, &original) {
        assert!(before.header.max_envelope_size.is_none_or(|n| n <= limit));
    }
    let Ok(Some(out)) = clamped else {
        return;
    };
    assert!(out.len() <= xml.len().saturating_add(20));
    // the number is at most the limit, everything else is as it was
    if let Ok(mut before) = original {
        let after = parse_envelope(&out, &limits).expect("the clamped request parses");
        assert!(before.header.max_envelope_size.is_none_or(|n| n > limit));
        before.header.max_envelope_size = Some(limit);
        assert_eq!(before, after);
    }
    assert!(matches!(clamp_max_envelope_size(&out, limit), Ok(None)));
});
