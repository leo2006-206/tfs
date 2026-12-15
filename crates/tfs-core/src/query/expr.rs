use std::collections::BTreeSet;

use regex::Regex;

use crate::error::{Result, TfsError};

#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    Str(String),
    Int(i64),
    Num(f64),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
}

#[derive(Debug, Clone)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Cmp {
        field: Vec<String>, // e.g. ["attrs", "http", "status"]
        op: CmpOp,
        lit: Literal,
        compiled_re: Option<Regex>,
    },
}

impl Expr {
    /// Parse a filter expression such as:
    /// `site == 'om1' and latency_ms > 500 or (status != 200 and path contains '/api/')`
    pub fn parse(input: &str) -> Result<Self> {
        let tokens = tokenize(input)?;
        if tokens.is_empty() {
            return Err(TfsError::Query("empty filter expression".into()));
        }
        let mut p = Parser {
            tokens: &tokens,
            pos: 0,
            depth: 0,
        };
        let expr = p.parse_or()?;
        if p.pos < p.tokens.len() {
            return Err(TfsError::Query(format!(
                "unexpected token {:?} in filter expression",
                p.tokens[p.pos]
            )));
        }
        Ok(expr)
    }

    /// Collect all field paths referenced by this expression (for top-level dotted key pruning).
    pub fn referenced_paths(&self, out: &mut Vec<Vec<String>>) {
        match self {
            Self::And(a, b) | Self::Or(a, b) => {
                a.referenced_paths(out);
                b.referenced_paths(out);
            }
            Self::Not(inner) => inner.referenced_paths(out),
            Self::Cmp { field, .. } => {
                out.push(field.clone());
            }
        }
    }

    /// Collect all top-level column/key names referenced by this expression (for column pruning).
    pub fn referenced_roots(&self, out: &mut BTreeSet<String>) {
        match self {
            Self::And(a, b) | Self::Or(a, b) => {
                a.referenced_roots(out);
                b.referenced_roots(out);
            }
            Self::Not(inner) => inner.referenced_roots(out),
            Self::Cmp { field, .. } => {
                if let Some(root) = field.first() {
                    out.insert(root.clone());
                }
            }
        }
    }

    /// Evaluate the expression against a field resolver closure.
    /// The resolver receives the path segments (e.g. `&["attrs", "status"]`) and returns
    /// `Option<FieldVal>` representing the cell/value in the current row.
    pub fn eval<'a, F>(&self, get: &F) -> bool
    where
        F: Fn(&[String]) -> Option<FieldVal<'a>>,
    {
        match self {
            Self::And(a, b) => a.eval(get) && b.eval(get),
            Self::Or(a, b) => a.eval(get) || b.eval(get),
            Self::Not(inner) => !inner.eval(get),
            Self::Cmp {
                field,
                op,
                lit,
                compiled_re,
            } => {
                let val = get(field);
                eval_cmp(val, *op, lit, compiled_re.as_ref())
            }
        }
    }
}

/// Lightweight value view for evaluating filter expressions against CSV cells or JSON values.
#[derive(Debug, Clone)]
pub enum FieldVal<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Num(f64),
    Str(&'a str),
    OwnedStr(String),
}

impl<'a> FieldVal<'a> {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            Self::OwnedStr(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            Self::Str(s) => s.trim().parse::<i64>().ok(),
            Self::OwnedStr(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn as_num(&self) -> Option<f64> {
        match self {
            Self::Int(i) => Some(*i as f64),
            Self::Num(n) if n.is_finite() => Some(*n),
            Self::Str(s) => s.trim().parse::<f64>().ok().filter(|n| n.is_finite()),
            Self::OwnedStr(s) => s.trim().parse::<f64>().ok().filter(|n| n.is_finite()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Str("true") | Self::Str("TRUE") | Self::Str("True") => Some(true),
            Self::Str("false") | Self::Str("FALSE") | Self::Str("False") => Some(false),
            Self::OwnedStr(s) if s.eq_ignore_ascii_case("true") => Some(true),
            Self::OwnedStr(s) if s.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        }
    }

    pub fn from_json(v: &'a serde_json::Value) -> Self {
        match v {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(b) => Self::Bool(*b),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else {
                    Self::Num(n.as_f64().unwrap_or(f64::NAN))
                }
            }
            serde_json::Value::String(s) => Self::Str(s.as_str()),
            other => Self::OwnedStr(other.to_string()),
        }
    }

    /// Construct from a raw CSV cell (unquoting surrounding `"..."` if present).
    pub fn from_csv_cell(raw: &'a str) -> Self {
        if raw.is_empty() {
            return Self::Null;
        }
        if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
            let inner = &raw[1..raw.len() - 1];
            if inner.contains("\"\"") {
                return Self::OwnedStr(inner.replace("\"\"", "\""));
            }
            return Self::Str(inner);
        }
        Self::Str(raw)
    }
}

fn eval_cmp(val: Option<FieldVal<'_>>, op: CmpOp, lit: &Literal, re: Option<&Regex>) -> bool {
    let val = match val {
        Some(v) => v,
        None => return matches!((op, lit), (CmpOp::Eq, Literal::Null)) || (op == CmpOp::Ne && *lit != Literal::Null),
    };

    if matches!(val, FieldVal::Null) {
        return match (op, lit) {
            (CmpOp::Eq, Literal::Null) => true,
            (CmpOp::Ne, Literal::Null) => false,
            (CmpOp::Ne, _) => true,
            _ => false,
        };
    }

    match (op, lit) {
        (CmpOp::Eq, Literal::Null) => false,
        (CmpOp::Ne, Literal::Null) => true,

        (CmpOp::Eq, Literal::Bool(b)) => val.as_bool() == Some(*b),
        (CmpOp::Ne, Literal::Bool(b)) => val.as_bool() != Some(*b),

        (CmpOp::Eq, Literal::Int(rhs)) => match val.as_i64() {
            Some(lhs) => lhs == *rhs,
            None => val.as_num().is_some_and(|lhs| lhs == (*rhs as f64)),
        },
        (CmpOp::Ne, Literal::Int(rhs)) => match val.as_i64() {
            Some(lhs) => lhs != *rhs,
            None => val.as_num().map_or(true, |lhs| lhs != (*rhs as f64)),
        },
        (CmpOp::Lt, Literal::Int(rhs)) => match val.as_i64() {
            Some(lhs) => lhs < *rhs,
            None => val.as_num().is_some_and(|lhs| lhs < (*rhs as f64)),
        },
        (CmpOp::Le, Literal::Int(rhs)) => match val.as_i64() {
            Some(lhs) => lhs <= *rhs,
            None => val.as_num().is_some_and(|lhs| lhs <= (*rhs as f64)),
        },
        (CmpOp::Gt, Literal::Int(rhs)) => match val.as_i64() {
            Some(lhs) => lhs > *rhs,
            None => val.as_num().is_some_and(|lhs| lhs > (*rhs as f64)),
        },
        (CmpOp::Ge, Literal::Int(rhs)) => match val.as_i64() {
            Some(lhs) => lhs >= *rhs,
            None => val.as_num().is_some_and(|lhs| lhs >= (*rhs as f64)),
        },

        (CmpOp::Eq, Literal::Num(rhs)) => val.as_num().is_some_and(|lhs| lhs == *rhs),
        (CmpOp::Ne, Literal::Num(rhs)) => val.as_num().map_or(true, |lhs| lhs != *rhs),
        (CmpOp::Lt, Literal::Num(rhs)) => val.as_num().is_some_and(|lhs| lhs < *rhs),
        (CmpOp::Le, Literal::Num(rhs)) => val.as_num().is_some_and(|lhs| lhs <= *rhs),
        (CmpOp::Gt, Literal::Num(rhs)) => val.as_num().is_some_and(|lhs| lhs > *rhs),
        (CmpOp::Ge, Literal::Num(rhs)) => val.as_num().is_some_and(|lhs| lhs >= *rhs),

        (CmpOp::Eq, Literal::Str(rhs)) => val_to_cmp_str(&val).as_deref() == Some(rhs.as_str()),
        (CmpOp::Ne, Literal::Str(rhs)) => val_to_cmp_str(&val).as_deref() != Some(rhs.as_str()),
        (CmpOp::Lt, Literal::Str(rhs)) => val_to_cmp_str(&val).is_some_and(|s| s.as_str() < rhs.as_str()),
        (CmpOp::Le, Literal::Str(rhs)) => val_to_cmp_str(&val).is_some_and(|s| s.as_str() <= rhs.as_str()),
        (CmpOp::Gt, Literal::Str(rhs)) => val_to_cmp_str(&val).is_some_and(|s| s.as_str() > rhs.as_str()),
        (CmpOp::Ge, Literal::Str(rhs)) => val_to_cmp_str(&val).is_some_and(|s| s.as_str() >= rhs.as_str()),

        (CmpOp::Contains, Literal::Str(rhs)) => {
            val_to_cmp_str(&val).is_some_and(|s| s.contains(rhs.as_str()))
        }
        (CmpOp::StartsWith, Literal::Str(rhs)) => {
            val_to_cmp_str(&val).is_some_and(|s| s.starts_with(rhs.as_str()))
        }
        (CmpOp::EndsWith, Literal::Str(rhs)) => {
            val_to_cmp_str(&val).is_some_and(|s| s.ends_with(rhs.as_str()))
        }
        (CmpOp::Regex, Literal::Str(_)) => match (re, val_to_cmp_str(&val)) {
            (Some(r), Some(s)) => r.is_match(&s),
            _ => false,
        },
        _ => false,
    }
}

fn val_to_cmp_str(v: &FieldVal<'_>) -> Option<String> {
    match v {
        FieldVal::Str(s) => Some((*s).to_string()),
        FieldVal::OwnedStr(s) => Some(s.clone()),
        FieldVal::Int(i) => Some(i.to_string()),
        FieldVal::Num(n) => Some(n.to_string()),
        FieldVal::Bool(b) => Some(b.to_string()),
        FieldVal::Null => None,
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Op(CmpOp),
    Ident(String),
    QuotedIdent(String),
    Str(String),
    Int(i64),
    Num(f64),
    Bool(bool),
    Null,
}

fn tokenize(s: &str) -> Result<Vec<Tok>> {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < n {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b'~' => {
                out.push(Tok::Op(CmpOp::Regex));
                i += 1;
            }
            b'=' => {
                if i + 1 < n && bytes[i + 1] == b'=' {
                    i += 2;
                } else {
                    i += 1;
                }
                out.push(Tok::Op(CmpOp::Eq));
            }
            b'!' => {
                if i + 1 < n && bytes[i + 1] == b'=' {
                    out.push(Tok::Op(CmpOp::Ne));
                    i += 2;
                } else {
                    out.push(Tok::Not);
                    i += 1;
                }
            }
            b'<' => {
                if i + 1 < n && bytes[i + 1] == b'=' {
                    out.push(Tok::Op(CmpOp::Le));
                    i += 2;
                } else {
                    out.push(Tok::Op(CmpOp::Lt));
                    i += 1;
                }
            }
            b'>' => {
                if i + 1 < n && bytes[i + 1] == b'=' {
                    out.push(Tok::Op(CmpOp::Ge));
                    i += 2;
                } else {
                    out.push(Tok::Op(CmpOp::Gt));
                    i += 1;
                }
            }
            b'&' if i + 1 < n && bytes[i + 1] == b'&' => {
                out.push(Tok::And);
                i += 2;
            }
            b'|' if i + 1 < n && bytes[i + 1] == b'|' => {
                out.push(Tok::Or);
                i += 2;
            }
            b'\'' | b'"' => {
                let q = b;
                i += 1;
                let mut buf = String::new();
                while i < n {
                    if bytes[i] == b'\\' && i + 1 < n {
                        i += 1;
                        let next_ch = s[i..].chars().next().unwrap();
                        let ch = match next_ch {
                            'n' => '\n',
                            't' => '\t',
                            'r' => '\r',
                            other => other,
                        };
                        buf.push(ch);
                        i += next_ch.len_utf8();
                        continue;
                    }
                    if bytes[i] == q {
                        break;
                    }
                    let ch = s[i..].chars().next().unwrap();
                    buf.push(ch);
                    i += ch.len_utf8();
                }
                if i >= n || bytes[i] != q {
                    return Err(TfsError::Query("unterminated string literal".into()));
                }
                i += 1;
                out.push(Tok::Str(buf));
            }
            b'`' => {
                // Backtick-quoted identifier (allows special chars like `^GSPC` or `http.status`)
                i += 1;
                let start = i;
                while i < n && bytes[i] != b'`' {
                    i += 1;
                }
                if i >= n {
                    return Err(TfsError::Query("unterminated backtick identifier".into()));
                }
                out.push(Tok::QuotedIdent(s[start..i].to_string()));
                i += 1;
            }
            _ => {
                // Number (optional leading '-' followed by digits, optional fractional part & exponent)
                if b.is_ascii_digit()
                    || (b == b'-' && i + 1 < n && bytes[i + 1].is_ascii_digit())
                {
                    let start = i;
                    let mut is_float = false;
                    if b == b'-' {
                        i += 1;
                    }
                    while i < n && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i < n && bytes[i] == b'.' {
                        is_float = true;
                        i += 1;
                        while i < n && bytes[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                    if i < n && (bytes[i] == b'e' || bytes[i] == b'E') {
                        let mut j = i + 1;
                        if j < n && (bytes[j] == b'+' || bytes[j] == b'-') {
                            j += 1;
                        }
                        if j < n && bytes[j].is_ascii_digit() {
                            is_float = true;
                            i = j;
                            while i < n && bytes[i].is_ascii_digit() {
                                i += 1;
                            }
                        }
                    }
                    let raw = &s[start..i];
                    if !is_float {
                        if let Ok(iv) = raw.parse::<i64>() {
                            out.push(Tok::Int(iv));
                            continue;
                        }
                    }
                    let num = raw
                        .parse::<f64>()
                        .ok()
                        .filter(|v| v.is_finite())
                        .ok_or_else(|| TfsError::Query(format!("invalid number '{raw}'")))?;
                    out.push(Tok::Num(num));
                } else {
                    // Identifier / keyword (allows dotted paths like `attrs.http.status` and `-`, `_`, `^`)
                    let start = i;
                    while i < n
                        && (bytes[i].is_ascii_alphanumeric()
                            || matches!(bytes[i], b'_' | b'.' | b'-' | b'^'))
                    {
                        i += 1;
                    }
                    if i == start {
                        return Err(TfsError::Query(format!(
                            "unexpected character '{}' in filter",
                            s[i..].chars().next().unwrap_or('?')
                        )));
                    }
                    let word = &s[start..i];
                    match word.to_ascii_lowercase().as_str() {
                        "and" => out.push(Tok::And),
                        "or" => out.push(Tok::Or),
                        "not" => out.push(Tok::Not),
                        "true" => out.push(Tok::Bool(true)),
                        "false" => out.push(Tok::Bool(false)),
                        "null" => out.push(Tok::Null),
                        "contains" => out.push(Tok::Op(CmpOp::Contains)),
                        "startswith" => out.push(Tok::Op(CmpOp::StartsWith)),
                        "endswith" => out.push(Tok::Op(CmpOp::EndsWith)),
                        _ => out.push(Tok::Ident(word.to_string())),
                    }
                }
            }
        }
    }

    Ok(out)
}

const MAX_EXPR_DEPTH: usize = 128;

struct Parser<'a> {
    tokens: &'a [Tok],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn enter(&mut self) -> Result<()> {
        if self.depth >= MAX_EXPR_DEPTH {
            return Err(TfsError::Query(format!(
                "expression nesting exceeds maximum depth ({MAX_EXPR_DEPTH})"
            )));
        }
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.tokens.get(self.pos)?.clone();
        self.pos += 1;
        Some(t)
    }

    fn parse_or(&mut self) -> Result<Expr> {
        self.enter()?;
        let res = (|| {
            let mut left = self.parse_and()?;
            while matches!(self.peek(), Some(Tok::Or)) {
                self.next();
                let right = self.parse_and()?;
                left = Expr::Or(Box::new(left), Box::new(right));
            }
            Ok(left)
        })();
        self.leave();
        res
    }

    fn parse_and(&mut self) -> Result<Expr> {
        self.enter()?;
        let res = (|| {
            let mut left = self.parse_unary()?;
            while matches!(self.peek(), Some(Tok::And)) {
                self.next();
                let right = self.parse_unary()?;
                left = Expr::And(Box::new(left), Box::new(right));
            }
            Ok(left)
        })();
        self.leave();
        res
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        self.enter()?;
        let res = (|| {
            if matches!(self.peek(), Some(Tok::Not)) {
                self.next();
                let inner = self.parse_unary()?;
                return Ok(Expr::Not(Box::new(inner)));
            }
            if matches!(self.peek(), Some(Tok::LParen)) {
                self.next();
                let inner = self.parse_or()?;
                if !matches!(self.next(), Some(Tok::RParen)) {
                    return Err(TfsError::Query("missing closing ')'".into()));
                }
                return Ok(inner);
            }
            self.parse_cmp()
        })();
        self.leave();
        res
    }

    fn parse_cmp(&mut self) -> Result<Expr> {
        let (field_str, is_quoted) = match self.next() {
            Some(Tok::Ident(s)) => (s, false),
            Some(Tok::QuotedIdent(s)) => (s, true),
            other => {
                return Err(TfsError::Query(format!(
                    "expected field name, got {:?}",
                    other
                )));
            }
        };
        let op = match self.next() {
            Some(Tok::Op(op)) => op,
            other => {
                return Err(TfsError::Query(format!(
                    "expected comparison operator after '{field_str}', got {:?}",
                    other
                )));
            }
        };
        let lit = match self.next() {
            Some(Tok::Str(s)) => Literal::Str(s),
            Some(Tok::Int(i)) => Literal::Int(i),
            Some(Tok::Num(n)) => Literal::Num(n),
            Some(Tok::Bool(b)) => Literal::Bool(b),
            Some(Tok::Null) => Literal::Null,
            Some(Tok::Ident(s)) => {
                return Err(TfsError::Query(format!(
                    "expected literal value (quote strings like '{s}'), got bare identifier '{s}'"
                )));
            }
            other => {
                return Err(TfsError::Query(format!(
                    "expected literal value, got {:?}",
                    other
                )));
            }
        };

        let compiled_re = if op == CmpOp::Regex {
            match &lit {
                Literal::Str(pat) => Some(
                    Regex::new(pat)
                        .map_err(|e| TfsError::Query(format!("invalid regex '{pat}': {e}")))?,
                ),
                _ => {
                    return Err(TfsError::Query(
                        "regex operator '~' requires a string pattern".into(),
                    ));
                }
            }
        } else {
            None
        };

        let field = if is_quoted {
            vec![field_str]
        } else {
            split_field_path(&field_str)
        };
        Ok(Expr::Cmp {
            field,
            op,
            lit,
            compiled_re,
        })
    }
}

pub fn split_field_path(path: &str) -> Vec<String> {
    path.split('.').map(ToString::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_eval_complex_expr() {
        let e = Expr::parse(
            "site == 'om1' and (latency_ms >= 500 or status != 200) and attrs.region contains 'east'",
        )
        .unwrap();
        let mut roots = BTreeSet::new();
        e.referenced_roots(&mut roots);
        assert_eq!(
            roots.into_iter().collect::<Vec<_>>(),
            vec!["attrs", "latency_ms", "site", "status"]
        );

        let ok = e.eval(&|path| match path {
            [a] if a == "site" => Some(FieldVal::Str("om1")),
            [a] if a == "latency_ms" => Some(FieldVal::Str("650")),
            [a] if a == "status" => Some(FieldVal::Str("200")),
            [a, b] if a == "attrs" && b == "region" => Some(FieldVal::Str("us-east-1")),
            _ => None,
        });
        assert!(ok);
    }
}
