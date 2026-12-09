//! OpenSSH-style "drunken bishop" randomart for a fingerprint.

const W: usize = 17;
const H: usize = 9;
const CHARS: &[u8] = b" .o+=*BOX@%&#/^";

/// Renders randomart for the raw fingerprint digest bytes, framed like
/// `ssh-keygen -lv`: `+--[ED25519 256]--+` ... `+----[SHA256]-----+`.
pub fn render(digest: &[u8], title: &str, hash: &str) -> String {
    let mut field = [[0u8; W]; H];
    let (mut x, mut y) = (W / 2, H / 2);
    for byte in digest {
        let mut b = *byte;
        for _ in 0..4 {
            x = if b & 1 == 1 { (x + 1).min(W - 1) } else { x.saturating_sub(1) };
            y = if b & 2 == 2 { (y + 1).min(H - 1) } else { y.saturating_sub(1) };
            field[y][x] = field[y][x].saturating_add(1);
            b >>= 2;
        }
    }
    let mut out = frame(title);
    out.push('\n');
    for (j, row) in field.iter().enumerate() {
        out.push('|');
        for (i, &n) in row.iter().enumerate() {
            let ch = if i == x && j == y {
                'E'
            } else if i == W / 2 && j == H / 2 {
                'S'
            } else {
                CHARS[(n as usize).min(CHARS.len() - 1)] as char
            };
            out.push(ch);
        }
        out.push_str("|\n");
    }
    out.push_str(&frame(hash));
    out
}

fn frame(label: &str) -> String {
    let label = format!("[{label}]");
    let label: String = label.chars().take(W).collect();
    let left = (W - label.len()) / 2;
    let right = W - label.len() - left;
    format!("+{}{}{}+", "-".repeat(left), label, "-".repeat(right))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_fixed_dimensions_and_frame() {
        let art = render(&[0xA5; 32], "ED25519 256", "SHA256");
        let lines: Vec<&str> = art.lines().collect();
        assert_eq!(lines.len(), H + 2);
        assert!(lines.iter().all(|l| l.chars().count() == W + 2));
        assert_eq!(lines[0], "+--[ED25519 256]--+");
        assert_eq!(lines[H + 1], "+----[SHA256]-----+");
        assert!(art.contains('S') || art.contains('E'));
    }

    #[test]
    fn is_deterministic() {
        let d: Vec<u8> = (0..32).collect();
        assert_eq!(render(&d, "t", "h"), render(&d, "t", "h"));
    }
}
