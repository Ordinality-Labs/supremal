//! Deterministic, `no_std` lexical syntax tokenizer for diff lines.

use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Keyword,
    String,
    Comment,
    Number,
    Type,
    Function,
    Punctuation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntaxToken {
    pub start: usize,
    pub end: usize,
    pub kind: TokenKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Language {
    Rust,
    JavaScript,
    Python,
    Go,
    C,
    Json,
    Css,
    Html,
    Shell,
    Toml,
    Yaml,
    Java,
    Sql,
}

fn detect_language(path: &str) -> Option<Language> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let (_, ext) = name.rsplit_once('.')?;
    let mut lower = [0u8; 8];
    if ext.len() > lower.len() || !ext.is_ascii() {
        return None;
    }
    for (dst, src) in lower.iter_mut().zip(ext.bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    match &lower[..ext.len()] {
        b"rs" => Some(Language::Rust),
        b"js" | b"mjs" | b"cjs" | b"jsx" | b"ts" | b"mts" | b"cts" | b"tsx" => {
            Some(Language::JavaScript)
        }
        b"py" | b"pyi" => Some(Language::Python),
        b"go" => Some(Language::Go),
        b"c" | b"h" | b"cc" | b"cpp" | b"cxx" | b"hpp" | b"hh" => Some(Language::C),
        b"json" | b"jsonc" => Some(Language::Json),
        b"css" | b"scss" => Some(Language::Css),
        b"html" | b"htm" | b"xml" | b"svg" => Some(Language::Html),
        b"sh" | b"bash" | b"zsh" => Some(Language::Shell),
        b"toml" => Some(Language::Toml),
        b"yaml" | b"yml" => Some(Language::Yaml),
        b"java" | b"kt" | b"cs" => Some(Language::Java),
        b"sql" => Some(Language::Sql),
        _ => None,
    }
}

/// Tokenize a single diff line into non-overlapping, sorted UTF-8 byte-range syntax tokens.
/// Returns an empty vector for unknown languages or lines exceeding `max_line_bytes`.
pub fn tokenize_line(path: &str, line: &str, max_line_bytes: usize) -> Vec<SyntaxToken> {
    if line.is_empty() || line.len() > max_line_bytes {
        return Vec::new();
    }
    let Some(lang) = detect_language(path) else {
        return Vec::new();
    };
    let mut tokens = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];

        // Skip whitespace.
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Line comments.
        if is_line_comment(lang, bytes, i) {
            tokens.push(SyntaxToken {
                start: i,
                end: bytes.len(),
                kind: TokenKind::Comment,
            });
            break;
        }

        // Block comments /* ... */ (single-line bounded).
        if supports_c_block_comment(lang) && bytes.get(i..i + 2) == Some(b"/*") {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && &bytes[i..i + 2] != b"*/" {
                i += 1;
            }
            i = if i + 1 < bytes.len() {
                i + 2
            } else {
                bytes.len()
            };
            tokens.push(SyntaxToken {
                start,
                end: i,
                kind: TokenKind::Comment,
            });
            continue;
        }

        // HTML comments <!-- ... -->.
        if lang == Language::Html && bytes.get(i..i + 4) == Some(b"<!--") {
            let start = i;
            i += 4;
            while i + 2 < bytes.len() && &bytes[i..i + 3] != b"-->" {
                i += 1;
            }
            i = if i + 2 < bytes.len() {
                i + 3
            } else {
                bytes.len()
            };
            tokens.push(SyntaxToken {
                start,
                end: i,
                kind: TokenKind::Comment,
            });
            continue;
        }

        // Double-quoted or backtick strings.
        if b == b'"'
            || (b == b'`' && matches!(lang, Language::JavaScript | Language::Go | Language::Shell))
        {
            let start = i;
            let quote = b;
            i = scan_quoted(bytes, i + 1, quote, lang != Language::Go || quote == b'"');
            tokens.push(SyntaxToken {
                start,
                end: i,
                kind: TokenKind::String,
            });
            continue;
        }

        // Single-quoted strings / Rust char literals.
        if b == b'\'' {
            if lang == Language::Rust {
                if let Some(end) = scan_rust_char_literal(line, i) {
                    tokens.push(SyntaxToken {
                        start: i,
                        end,
                        kind: TokenKind::String,
                    });
                    i = end;
                    continue;
                }
                // Lifetime or lone apostrophe -> punctuation.
                tokens.push(SyntaxToken {
                    start: i,
                    end: i + 1,
                    kind: TokenKind::Punctuation,
                });
                i += 1;
                continue;
            }
            if !matches!(lang, Language::Json) {
                let start = i;
                i = scan_quoted(bytes, i + 1, b'\'', true);
                tokens.push(SyntaxToken {
                    start,
                    end: i,
                    kind: TokenKind::String,
                });
                continue;
            }
        }

        // Numbers.
        if b.is_ascii_digit() || (b == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            let start = i;
            i = scan_number(bytes, i);
            tokens.push(SyntaxToken {
                start,
                end: i,
                kind: TokenKind::Number,
            });
            continue;
        }

        // Identifiers / keywords / types / functions.
        if b.is_ascii_alphabetic()
            || b == b'_'
            || (lang == Language::Css && b == b'-' && bytes.get(i + 1) == Some(&b'-'))
        {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || (matches!(lang, Language::Css | Language::Html) && bytes[i] == b'-'))
            {
                i += 1;
            }
            let word = &line[start..i];
            if let Some(kind) = classify_identifier(lang, word, bytes, i) {
                tokens.push(SyntaxToken {
                    start,
                    end: i,
                    kind,
                });
            }
            continue;
        }

        // Punctuation (ASCII).
        if b.is_ascii_punctuation() {
            let start = i;
            i += 1;
            while i < bytes.len()
                && bytes[i].is_ascii_punctuation()
                && !matches!(bytes[i], b'"' | b'\'' | b'`')
                && !is_line_comment(lang, bytes, i)
                && !(supports_c_block_comment(lang) && bytes.get(i..i + 2) == Some(b"/*"))
                && !(lang == Language::Html && bytes.get(i..i + 4) == Some(b"<!--"))
            {
                i += 1;
            }
            tokens.push(SyntaxToken {
                start,
                end: i,
                kind: TokenKind::Punctuation,
            });
            continue;
        }

        // Non-ASCII UTF-8 character: advance by full char length so boundaries stay valid.
        if let Some(ch) = line[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    tokens
}

fn is_line_comment(lang: Language, bytes: &[u8], i: usize) -> bool {
    match lang {
        Language::Rust
        | Language::JavaScript
        | Language::Go
        | Language::C
        | Language::Java
        | Language::Json
        | Language::Css => bytes.get(i..i + 2) == Some(b"//"),
        Language::Python | Language::Shell | Language::Toml | Language::Yaml => bytes[i] == b'#',
        Language::Sql => bytes.get(i..i + 2) == Some(b"--"),
        Language::Html => false,
    }
}

fn supports_c_block_comment(lang: Language) -> bool {
    matches!(
        lang,
        Language::Rust
            | Language::JavaScript
            | Language::Go
            | Language::C
            | Language::Css
            | Language::Java
            | Language::Sql
    )
}

fn scan_quoted(bytes: &[u8], mut i: usize, quote: u8, allow_escape: bool) -> usize {
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if escaped {
            escaped = false;
            continue;
        }
        if allow_escape && b == b'\\' {
            escaped = true;
            continue;
        }
        if b == quote {
            break;
        }
    }
    i
}

fn scan_rust_char_literal(line: &str, start: usize) -> Option<usize> {
    let rest = line.get(start + 1..)?;
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first == '\'' {
        return None;
    }
    if first == '\\' {
        // Escaped char like '\n', '\'', '\x7f', '\u{1234}'.
        for (offset, ch) in chars {
            if ch == '\'' {
                return Some(start + 1 + offset + 1);
            }
            if offset > 10 {
                return None;
            }
        }
        return None;
    }
    let (offset, next) = chars.next()?;
    (next == '\'').then_some(start + 1 + offset + 1)
}

fn scan_number(bytes: &[u8], mut i: usize) -> usize {
    if bytes[i] == b'0'
        && matches!(
            bytes.get(i + 1),
            Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O')
        )
    {
        i += 2;
        while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
            i += 1;
        }
    } else {
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            i += 1;
        }
        if bytes.get(i) == Some(&b'.') && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
        }
        if matches!(bytes.get(i), Some(b'e' | b'E')) {
            let exp_start = i;
            i += 1;
            if matches!(bytes.get(i), Some(b'+' | b'-')) {
                i += 1;
            }
            let digits_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
            if i == digits_start {
                i = exp_start;
            }
        }
    }
    // Optional numeric suffix (e.g. 42u32, 10px, 1.5f64).
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    i
}

fn followed_by_paren(bytes: &[u8], mut i: usize) -> bool {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    bytes.get(i) == Some(&b'(')
}

fn classify_identifier(lang: Language, word: &str, bytes: &[u8], end: usize) -> Option<TokenKind> {
    if is_keyword(lang, word) {
        return Some(TokenKind::Keyword);
    }
    if is_primitive_type(lang, word) {
        return Some(TokenKind::Type);
    }
    if !matches!(lang, Language::Json | Language::Toml | Language::Yaml)
        && followed_by_paren(bytes, end)
    {
        return Some(TokenKind::Function);
    }
    if matches!(
        lang,
        Language::Rust
            | Language::JavaScript
            | Language::Python
            | Language::Go
            | Language::C
            | Language::Java
    ) && word.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
        && word.bytes().any(|b| b.is_ascii_lowercase())
    {
        return Some(TokenKind::Type);
    }
    None
}

fn is_keyword(lang: Language, word: &str) -> bool {
    match lang {
        Language::Rust => matches!(
            word,
            "as" | "async"
                | "await"
                | "break"
                | "const"
                | "continue"
                | "crate"
                | "dyn"
                | "else"
                | "enum"
                | "extern"
                | "false"
                | "fn"
                | "for"
                | "if"
                | "impl"
                | "in"
                | "let"
                | "loop"
                | "match"
                | "mod"
                | "move"
                | "mut"
                | "pub"
                | "ref"
                | "return"
                | "self"
                | "Self"
                | "static"
                | "struct"
                | "super"
                | "trait"
                | "true"
                | "type"
                | "unsafe"
                | "use"
                | "where"
                | "while"
        ),
        Language::JavaScript => matches!(
            word,
            "as" | "async"
                | "await"
                | "break"
                | "case"
                | "catch"
                | "class"
                | "const"
                | "continue"
                | "debugger"
                | "default"
                | "delete"
                | "do"
                | "else"
                | "enum"
                | "export"
                | "extends"
                | "false"
                | "finally"
                | "for"
                | "from"
                | "function"
                | "if"
                | "implements"
                | "import"
                | "in"
                | "instanceof"
                | "interface"
                | "let"
                | "new"
                | "null"
                | "of"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "readonly"
                | "return"
                | "static"
                | "super"
                | "switch"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "type"
                | "typeof"
                | "undefined"
                | "var"
                | "void"
                | "while"
                | "with"
                | "yield"
        ),
        Language::Python => matches!(
            word,
            "False"
                | "None"
                | "True"
                | "and"
                | "as"
                | "assert"
                | "async"
                | "await"
                | "break"
                | "class"
                | "continue"
                | "def"
                | "del"
                | "elif"
                | "else"
                | "except"
                | "finally"
                | "for"
                | "from"
                | "global"
                | "if"
                | "import"
                | "in"
                | "is"
                | "lambda"
                | "match"
                | "nonlocal"
                | "not"
                | "or"
                | "pass"
                | "raise"
                | "return"
                | "try"
                | "while"
                | "with"
                | "yield"
        ),
        Language::Go => matches!(
            word,
            "break"
                | "case"
                | "chan"
                | "const"
                | "continue"
                | "default"
                | "defer"
                | "else"
                | "fallthrough"
                | "false"
                | "for"
                | "func"
                | "go"
                | "goto"
                | "if"
                | "import"
                | "interface"
                | "map"
                | "nil"
                | "package"
                | "range"
                | "return"
                | "select"
                | "struct"
                | "switch"
                | "true"
                | "type"
                | "var"
        ),
        Language::C => matches!(
            word,
            "auto"
                | "break"
                | "case"
                | "class"
                | "const"
                | "constexpr"
                | "continue"
                | "default"
                | "do"
                | "else"
                | "enum"
                | "extern"
                | "false"
                | "for"
                | "goto"
                | "if"
                | "inline"
                | "namespace"
                | "new"
                | "nullptr"
                | "private"
                | "protected"
                | "public"
                | "return"
                | "sizeof"
                | "static"
                | "struct"
                | "switch"
                | "template"
                | "this"
                | "true"
                | "typedef"
                | "typename"
                | "union"
                | "using"
                | "virtual"
                | "volatile"
                | "while"
        ),
        Language::Json | Language::Toml | Language::Yaml => {
            matches!(word, "true" | "false" | "null" | "True" | "False" | "None")
        }
        Language::Css => matches!(
            word,
            "important"
                | "inherit"
                | "initial"
                | "unset"
                | "none"
                | "auto"
                | "solid"
                | "flex"
                | "grid"
                | "block"
                | "inline"
                | "media"
                | "root"
                | "from"
                | "to"
        ),
        Language::Html => matches!(
            word,
            "html"
                | "head"
                | "body"
                | "div"
                | "span"
                | "section"
                | "header"
                | "footer"
                | "main"
                | "aside"
                | "nav"
                | "button"
                | "input"
                | "form"
                | "label"
                | "script"
                | "style"
                | "link"
                | "meta"
                | "title"
                | "ul"
                | "ol"
                | "li"
                | "a"
                | "p"
                | "h1"
                | "h2"
                | "h3"
                | "code"
                | "pre"
        ),
        Language::Shell => matches!(
            word,
            "case"
                | "do"
                | "done"
                | "elif"
                | "else"
                | "esac"
                | "export"
                | "fi"
                | "for"
                | "function"
                | "if"
                | "in"
                | "local"
                | "readonly"
                | "return"
                | "set"
                | "then"
                | "unset"
                | "until"
                | "while"
        ),
        Language::Java => matches!(
            word,
            "abstract"
                | "async"
                | "await"
                | "break"
                | "case"
                | "catch"
                | "class"
                | "const"
                | "continue"
                | "default"
                | "do"
                | "else"
                | "enum"
                | "extends"
                | "false"
                | "final"
                | "finally"
                | "for"
                | "fun"
                | "if"
                | "implements"
                | "import"
                | "in"
                | "interface"
                | "namespace"
                | "new"
                | "null"
                | "override"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "record"
                | "return"
                | "sealed"
                | "static"
                | "struct"
                | "super"
                | "switch"
                | "this"
                | "throw"
                | "true"
                | "try"
                | "using"
                | "val"
                | "var"
                | "void"
                | "while"
        ),
        Language::Sql => {
            matches!(
                word,
                "SELECT"
                    | "FROM"
                    | "WHERE"
                    | "INSERT"
                    | "INTO"
                    | "VALUES"
                    | "UPDATE"
                    | "SET"
                    | "DELETE"
                    | "CREATE"
                    | "TABLE"
                    | "INDEX"
                    | "DROP"
                    | "ALTER"
                    | "JOIN"
                    | "LEFT"
                    | "RIGHT"
                    | "INNER"
                    | "OUTER"
                    | "ON"
                    | "AS"
                    | "AND"
                    | "OR"
                    | "NOT"
                    | "NULL"
                    | "IS"
                    | "IN"
                    | "ORDER"
                    | "BY"
                    | "GROUP"
                    | "HAVING"
                    | "LIMIT"
                    | "PRIMARY"
                    | "KEY"
                    | "FOREIGN"
                    | "REFERENCES"
                    | "UNIQUE"
                    | "DEFAULT"
                    | "BEGIN"
                    | "COMMIT"
                    | "ROLLBACK"
                    | "select"
                    | "from"
                    | "where"
                    | "insert"
                    | "into"
                    | "values"
                    | "update"
                    | "set"
                    | "delete"
                    | "create"
                    | "table"
                    | "index"
                    | "drop"
                    | "alter"
                    | "join"
                    | "on"
                    | "as"
                    | "and"
                    | "or"
                    | "not"
                    | "null"
                    | "is"
                    | "in"
                    | "order"
                    | "by"
                    | "group"
                    | "limit"
            )
        }
    }
}

fn is_primitive_type(lang: Language, word: &str) -> bool {
    match lang {
        Language::Rust => matches!(
            word,
            "bool"
                | "char"
                | "str"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
                | "f32"
                | "f64"
        ),
        Language::Go => matches!(
            word,
            "bool"
                | "byte"
                | "error"
                | "float32"
                | "float64"
                | "int"
                | "int8"
                | "int16"
                | "int32"
                | "int64"
                | "rune"
                | "string"
                | "uint"
                | "uint8"
                | "uint16"
                | "uint32"
                | "uint64"
                | "uintptr"
                | "any"
        ),
        Language::C | Language::Java => matches!(
            word,
            "bool"
                | "boolean"
                | "byte"
                | "char"
                | "double"
                | "float"
                | "int"
                | "long"
                | "short"
                | "signed"
                | "size_t"
                | "string"
                | "uint8_t"
                | "uint16_t"
                | "uint32_t"
                | "uint64_t"
                | "int32_t"
                | "int64_t"
                | "unsigned"
                | "void"
        ),
        Language::JavaScript => matches!(
            word,
            "string" | "number" | "boolean" | "bigint" | "symbol" | "never" | "unknown" | "any"
        ),
        Language::Python => matches!(
            word,
            "int" | "str" | "float" | "bool" | "bytes" | "list" | "dict" | "set" | "tuple"
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizes_rust_keywords_types_functions_strings_comments_and_numbers() {
        let line =
            r#"pub fn parse(raw: &str) -> Result<u32, Error> { let n = 42_u32; "hi" // note"#;
        let tokens = tokenize_line("crates/forge-core/src/diff.rs", line, 4096);
        let texts: Vec<(&str, TokenKind)> = tokens
            .iter()
            .map(|t| (&line[t.start..t.end], t.kind))
            .collect();
        assert!(texts.contains(&("pub", TokenKind::Keyword)));
        assert!(texts.contains(&("fn", TokenKind::Keyword)));
        assert!(texts.contains(&("parse", TokenKind::Function)));
        assert!(texts.contains(&("str", TokenKind::Type)));
        assert!(texts.contains(&("Result", TokenKind::Type)));
        assert!(texts.contains(&("u32", TokenKind::Type)));
        assert!(texts.contains(&("Error", TokenKind::Type)));
        assert!(texts.contains(&("42_u32", TokenKind::Number)));
        assert!(texts.contains(&("\"hi\"", TokenKind::String)));
        assert!(texts.contains(&("// note", TokenKind::Comment)));
    }

    #[test]
    fn handles_rust_lifetimes_and_char_literals() {
        let line = "fn f<'a>(c: char) -> &'a str { let x = '\\n'; \"ok\" }";
        let tokens = tokenize_line("src/lib.rs", line, 4096);
        let texts: Vec<(&str, TokenKind)> = tokens
            .iter()
            .map(|t| (&line[t.start..t.end], t.kind))
            .collect();
        assert!(texts.contains(&("'\\n'", TokenKind::String)));
        assert!(texts.contains(&("\"ok\"", TokenKind::String)));
        assert!(texts.contains(&("str", TokenKind::Type)));
    }

    #[test]
    fn preserves_utf8_boundaries_and_respects_limits_and_unknown_extensions() {
        let line = "let s = \"עברית 🎉\"; // коммент";
        let tokens = tokenize_line("a.rs", line, 4096);
        assert!(!tokens.is_empty());
        for token in &tokens {
            assert!(token.start < token.end);
            assert!(token.end <= line.len());
            assert!(line.is_char_boundary(token.start));
            assert!(line.is_char_boundary(token.end));
        }
        assert!(tokenize_line("a.rs", line, 5).is_empty());
        assert!(tokenize_line("README.unknown", line, 4096).is_empty());
    }
}
