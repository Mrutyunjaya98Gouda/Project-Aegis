//! What a USB device says about itself, read from its raw descriptors.
//!
//! The device chooses these bytes, so nothing here may trust a length or a count. A
//! classification only decides what happens *before* a person has approved the device.

use serde::{Deserialize, Serialize};

const CLASS_HID: u8 = 0x03;
const CLASS_STORAGE: u8 = 0x08;
const CLASS_HUB: u8 = 0x09;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptors {
    pub class: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    /// Of every configuration and alternate setting, without repetitions.
    pub interfaces: Vec<Interface>,
}

/// Decides what may happen to a device without a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Only a hub. The devices behind it are checked on their own.
    Hub,
    /// Only mass storage, so it can be scanned.
    Storage,
    /// Everything else. It stays off until a person approves it.
    Other,
    /// Mass storage together with something else, as attack tools that pose as a drive do.
    Disguised,
    /// The descriptors cannot be understood.
    Malformed,
}

/// Reads the sysfs file `descriptors`: the device descriptor, then every configuration.
pub fn parse(raw: &[u8]) -> Result<Descriptors, &'static str> {
    let device = raw.get(..18).ok_or("the device descriptor is incomplete")?;
    if device[0] != 18 || device[1] != 1 {
        return Err("the device descriptor is not valid");
    }
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut configurations = 0;
    let mut rest = &raw[18..];
    while !rest.is_empty() {
        if rest.len() < 9 || rest[0] != 9 || rest[1] != 2 {
            return Err("a configuration descriptor is not valid");
        }
        let total = usize::from(u16::from_le_bytes([rest[2], rest[3]]));
        if total < 9 || total > rest.len() {
            return Err("a configuration descriptor has the wrong length");
        }
        let (configuration, following) = rest.split_at(total);
        rest = following;
        configurations += 1;
        let mut at = 9;
        while at < total {
            let length = usize::from(configuration[at]);
            if length < 2 || at + length > total {
                return Err("a descriptor has the wrong length");
            }
            if configuration[at + 1] == 4 {
                if length < 9 {
                    return Err("an interface descriptor is too short");
                }
                let found = Interface {
                    class: configuration[at + 5],
                    subclass: configuration[at + 6],
                    protocol: configuration[at + 7],
                };
                if !interfaces.contains(&found) {
                    interfaces.push(found);
                }
            }
            at += length;
        }
    }
    if configurations != device[17] || configurations == 0 {
        return Err("the number of configurations is wrong");
    }
    Ok(Descriptors {
        class: device[4],
        vendor_id: u16::from_le_bytes([device[8], device[9]]),
        product_id: u16::from_le_bytes([device[10], device[11]]),
        interfaces,
    })
}

impl Descriptors {
    pub fn kind(&self) -> Kind {
        let all = |class| self.interfaces.iter().all(|i| i.class == class);
        let any = |class| self.interfaces.iter().any(|i| i.class == class);
        if self.interfaces.is_empty() {
            Kind::Other
        } else if self.class == CLASS_HUB && all(CLASS_HUB) {
            Kind::Hub
        } else if matches!(self.class, 0 | CLASS_STORAGE) && all(CLASS_STORAGE) {
            Kind::Storage
        } else if any(CLASS_STORAGE) {
            Kind::Disguised
        } else {
            Kind::Other
        }
    }
}

impl Interface {
    /// What the interface can do, in words for a person who has to decide.
    pub fn label(self) -> &'static str {
        match (self.class, self.subclass, self.protocol) {
            (0x01, ..) => "audio",
            (0x02 | 0x0a, ..) => "network or serial",
            (CLASS_HID, _, 1) => "keyboard",
            // What it really sends is in a report descriptor, which Linux only reads once
            // the device is on. It may have keys, whatever is said here.
            (CLASS_HID, _, 2) => "mouse, may act as a keyboard",
            (CLASS_HID, ..) => "input device, may act as a keyboard",
            (0x06, ..) => "camera or phone",
            (0x07, ..) => "printer",
            (CLASS_STORAGE, ..) => "disk",
            (CLASS_HUB, ..) => "hub",
            (0x0b, ..) => "smart card reader",
            (0x0e, ..) => "video",
            (0xe0, ..) => "wireless adapter",
            (0xfe, 1, _) => "firmware update",
            _ => "vendor-specific, may act as anything",
        }
    }
}

/// The distinct labels of some interfaces.
pub fn labels(interfaces: &[Interface]) -> Vec<&'static str> {
    let mut labels = Vec::new();
    for label in interfaces.iter().map(|i| i.label()) {
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    labels
}

/// Makes text from a device safe to show. It could hold terminal commands, or characters
/// that reverse the reading direction to hide what follows.
pub fn clean_text(text: &str) -> String {
    text.trim()
        .chars()
        .take(128)
        .map(|c| match c {
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' => {
                '\u{fffd}'
            }
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}' => {
                '\u{fffd}'
            }
            c if c.is_control() => '\u{fffd}',
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// What Linux showed for a QEMU disk.
    const QEMU_DISK: &str = "12010003000000 09f446010000000102030109022c00010106c0000904000002\
                             0806500007058102000400063 00f00000007050202000400 06300f000000";

    fn disk() -> Vec<u8> {
        let digits: String = QEMU_DISK.split_whitespace().collect();
        (0..digits.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
            .collect()
    }

    fn device(class: u8, configurations: &[&[(u8, u8, u8)]]) -> Vec<u8> {
        let mut raw = vec![18, 1, 0, 2, class, 0, 0, 64, 1, 2, 3, 4, 0, 0, 0, 0, 0];
        raw.push(configurations.len() as u8);
        for interfaces in configurations {
            let total = 9 + 9 * interfaces.len() as u8;
            raw.extend([9, 2, total, 0, interfaces.len() as u8, 1, 0, 0x80, 50]);
            for (i, (class, subclass, protocol)) in interfaces.iter().enumerate() {
                raw.extend([9, 4, i as u8, 0, 0, *class, *subclass, *protocol, 0]);
            }
        }
        raw
    }

    fn kind(raw: &[u8]) -> Kind {
        parse(raw).unwrap().kind()
    }

    #[test]
    fn a_real_disk() {
        let parsed = parse(&disk()).unwrap();
        assert_eq!((parsed.vendor_id, parsed.product_id), (0x46f4, 0x0001));
        assert_eq!(parsed.interfaces, [Interface { class: 8, subclass: 6, protocol: 0x50 }]);
        assert_eq!(parsed.kind(), Kind::Storage);
    }

    #[test]
    fn only_pure_devices_are_handled_without_a_person() {
        const DISK: (u8, u8, u8) = (8, 6, 0x50);
        const KEYBOARD: (u8, u8, u8) = (3, 1, 1);
        const HUB: (u8, u8, u8) = (9, 0, 0);
        assert_eq!(kind(&device(0, &[&[DISK, DISK]])), Kind::Storage);
        assert_eq!(kind(&device(9, &[&[HUB]])), Kind::Hub);
        assert_eq!(kind(&device(0, &[&[KEYBOARD]])), Kind::Other);
        assert_eq!(kind(&device(0, &[&[]])), Kind::Other);
        // A keyboard hidden beside a disk, or in a second configuration.
        assert_eq!(kind(&device(0, &[&[DISK, KEYBOARD]])), Kind::Disguised);
        assert_eq!(kind(&device(0, &[&[DISK], &[KEYBOARD]])), Kind::Disguised);
        // The class of the device and of its interfaces disagree.
        assert_eq!(kind(&device(9, &[&[DISK]])), Kind::Disguised);
        assert_eq!(kind(&device(9, &[&[HUB, KEYBOARD]])), Kind::Other);
        assert_eq!(kind(&device(0, &[&[HUB]])), Kind::Other);
        assert_eq!(kind(&device(0xff, &[&[DISK]])), Kind::Disguised);
    }

    #[test]
    fn damaged_descriptors_are_refused() {
        let good = disk();
        for length in 0..good.len() {
            assert!(parse(&good[..length]).is_err(), "{length} bytes were accepted");
        }
        // A descriptor of length zero must not loop for ever.
        let mut raw = good.clone();
        raw[18 + 9] = 0;
        assert!(parse(&raw).is_err());
        // A configuration that the device announces but does not show.
        let mut raw = good;
        raw[17] = 2;
        assert!(parse(&raw).is_err());
        assert!(parse(&device(0, &[])).is_err(), "no configuration at all");
        // A configuration that is shorter than its own beginning, and an interface that is.
        let mut raw = device(0, &[&[(8, 6, 0x50)]]);
        raw[20] = 8;
        assert!(parse(&raw).is_err());
        let mut raw = device(0, &[&[(8, 6, 0x50)]]);
        raw[27] = 8;
        raw.pop();
        raw[20] -= 1;
        assert_eq!(parse(&raw).unwrap_err(), "an interface descriptor is too short");
    }

    #[test]
    fn each_function_is_named_once() {
        let raw = device(0, &[&[(3, 1, 1), (3, 1, 1), (3, 0, 0), (3, 0, 5), (0xff, 0, 0)]]);
        let expected = [
            "keyboard",
            "input device, may act as a keyboard",
            "vendor-specific, may act as anything",
        ];
        assert_eq!(labels(&parse(&raw).unwrap().interfaces), expected);
    }

    #[test]
    fn text_from_a_device_cannot_control_a_terminal() {
        assert_eq!(
            clean_text(" Disk\u{1b}[2J\u{202e}gpj\u{7} "),
            "Disk\u{fffd}[2J\u{fffd}gpj\u{fffd}"
        );
        assert_eq!(clean_text("Zo\u{eb} \u{1f600}"), "Zo\u{eb} \u{1f600}");
        assert_eq!(clean_text(&"x".repeat(500)).len(), 128);
    }

    proptest! {
        #[test]
        fn random_bytes_do_not_crash_the_parser(mut raw in prop::collection::vec(any::<u8>(), 0..300)) {
            let _ = parse(&raw);
            if raw.len() >= 18 {
                (raw[0], raw[1]) = (18, 1);
                let _ = parse(&raw).map(|d| d.kind());
            }
        }

        #[test]
        fn a_changed_disk_is_never_a_crash(at in 0..62usize, value in any::<u8>()) {
            let mut raw = disk();
            raw[at] = value;
            let _ = parse(&raw).map(|d| d.kind());
        }
    }
}
