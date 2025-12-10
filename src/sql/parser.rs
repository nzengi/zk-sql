//! SQL Parser
//!
//! Parses SQL query strings into AST structures.
//! Supports a subset of SQL optimized for ZK proof generation.

use crate::sql::ast::*;
use std::iter::Peekable;
use std::str::Chars;

/// SQL Parser errors
#[derive(Debug, Clone, PartialEq)]
pub enum ParseError {
    UnexpectedToken { expected: String, found: String },
    UnexpectedEnd,
    InvalidNumber(String),
    InvalidOperator(String),
    InvalidKeyword(String),
    UnclosedString,
    SyntaxError(String),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::UnexpectedToken { expected, found } => {
                write!(f, "Expected {}, found '{}'", expected, found)
            }
            ParseError::UnexpectedEnd => write!(f, "Unexpected end of input"),
            ParseError::InvalidNumber(s) => write!(f, "Invalid number: {}", s),
            ParseError::InvalidOperator(s) => write!(f, "Invalid operator: {}", s),
            ParseError::InvalidKeyword(s) => write!(f, "Invalid keyword: {}", s),
            ParseError::UnclosedString => write!(f, "Unclosed string literal"),
            ParseError::SyntaxError(s) => write!(f, "Syntax error: {}", s),
        }
    }
}

impl std::error::Error for ParseError {}

/// Token types
#[derive(Debug, Clone, PartialEq)]
enum Token {
    // Keywords
    Select,
    From,
    Where,
    And,
    Or,
    Not,
    Limit,
    Offset,
    OrderBy,
    Asc,
    Desc,
    True,
    False,
    Null,
    Count,
    Sum,
    Avg,
    Min,
    Max,

    // Symbols
    Star,
    Comma,
    LeftParen,
    RightParen,
    Semicolon,

    // Operators
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,

    // Literals
    Identifier(String),
    Integer(i64),
    Float(f64),
    String(String),

    // End of input
    Eof,
}

/// SQL Lexer
struct Lexer<'a> {
    input: Peekable<Chars<'a>>,
    current_char: Option<char>,
}

impl<'a> Lexer<'a> {
    fn new(input: &'a str) -> Self {
        let mut lexer = Self {
            input: input.chars().peekable(),
            current_char: None,
        };
        lexer.advance();
        lexer
    }

    fn advance(&mut self) {
        self.current_char = self.input.next();
    }

    fn peek(&mut self) -> Option<&char> {
        self.input.peek()
    }

    fn skip_whitespace(&mut self) {
        while let Some(c) = self.current_char {
            if c.is_whitespace() {
                self.advance();
            } else {
                break;
            }
        }
    }

    fn read_identifier(&mut self) -> String {
        let mut result = String::new();
        while let Some(c) = self.current_char {
            if c.is_alphanumeric() || c == '_' {
                result.push(c);
                self.advance();
            } else {
                break;
            }
        }
        result
    }

    fn read_number(&mut self) -> Result<Token, ParseError> {
        let mut result = String::new();
        let mut has_dot = false;

        while let Some(c) = self.current_char {
            if c.is_ascii_digit() {
                result.push(c);
                self.advance();
            } else if c == '.' && !has_dot {
                has_dot = true;
                result.push(c);
                self.advance();
            } else {
                break;
            }
        }

        if has_dot {
            result.parse::<f64>()
                .map(Token::Float)
                .map_err(|_| ParseError::InvalidNumber(result))
        } else {
            result.parse::<i64>()
                .map(Token::Integer)
                .map_err(|_| ParseError::InvalidNumber(result))
        }
    }

    fn read_string(&mut self, quote: char) -> Result<String, ParseError> {
        self.advance(); // Skip opening quote
        let mut result = String::new();

        while let Some(c) = self.current_char {
            if c == quote {
                self.advance(); // Skip closing quote
                return Ok(result);
            } else if c == '\\' {
                self.advance();
                if let Some(escaped) = self.current_char {
                    result.push(match escaped {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        _ => escaped,
                    });
                    self.advance();
                }
            } else {
                result.push(c);
                self.advance();
            }
        }

        Err(ParseError::UnclosedString)
    }

    fn next_token(&mut self) -> Result<Token, ParseError> {
        self.skip_whitespace();

        let c = match self.current_char {
            Some(c) => c,
            None => return Ok(Token::Eof),
        };

        // Single character tokens
        let token = match c {
            '*' => { self.advance(); Token::Star }
            ',' => { self.advance(); Token::Comma }
            '(' => { self.advance(); Token::LeftParen }
            ')' => { self.advance(); Token::RightParen }
            ';' => { self.advance(); Token::Semicolon }
            '=' => { self.advance(); Token::Eq }
            '<' => {
                self.advance();
                if self.current_char == Some('=') {
                    self.advance();
                    Token::Le
                } else if self.current_char == Some('>') {
                    self.advance();
                    Token::Ne
                } else {
                    Token::Lt
                }
            }
            '>' => {
                self.advance();
                if self.current_char == Some('=') {
                    self.advance();
                    Token::Ge
                } else {
                    Token::Gt
                }
            }
            '!' => {
                self.advance();
                if self.current_char == Some('=') {
                    self.advance();
                    Token::Ne
                } else {
                    return Err(ParseError::InvalidOperator("!".to_string()));
                }
            }
            '\'' | '"' => {
                let s = self.read_string(c)?;
                Token::String(s)
            }
            _ if c.is_ascii_digit() => {
                return self.read_number();
            }
            _ if c.is_alphabetic() || c == '_' => {
                let ident = self.read_identifier();
                match ident.to_uppercase().as_str() {
                    "SELECT" => Token::Select,
                    "FROM" => Token::From,
                    "WHERE" => Token::Where,
                    "AND" => Token::And,
                    "OR" => Token::Or,
                    "NOT" => Token::Not,
                    "LIMIT" => Token::Limit,
                    "OFFSET" => Token::Offset,
                    "ORDER" => {
                        // Check for "ORDER BY"
                        self.skip_whitespace();
                        let next = self.read_identifier();
                        if next.to_uppercase() == "BY" {
                            Token::OrderBy
                        } else {
                            return Err(ParseError::InvalidKeyword(format!("ORDER {}", next)));
                        }
                    }
                    "ASC" => Token::Asc,
                    "DESC" => Token::Desc,
                    "TRUE" => Token::True,
                    "FALSE" => Token::False,
                    "NULL" => Token::Null,
                    "COUNT" => Token::Count,
                    "SUM" => Token::Sum,
                    "AVG" => Token::Avg,
                    "MIN" => Token::Min,
                    "MAX" => Token::Max,
                    _ => Token::Identifier(ident),
                }
            }
            _ => {
                return Err(ParseError::SyntaxError(format!("Unexpected character: {}", c)));
            }
        };

        Ok(token)
    }
}

/// SQL Parser
pub struct SqlParser {
    tokens: Vec<Token>,
    pos: usize,
}

impl SqlParser {
    /// Parse a SQL query string
    pub fn parse(input: &str) -> Result<SqlQuery, ParseError> {
        let mut lexer = Lexer::new(input);
        let mut tokens = Vec::new();

        loop {
            let token = lexer.next_token()?;
            let is_eof = token == Token::Eof;
            tokens.push(token);
            if is_eof {
                break;
            }
        }

        let mut parser = Self { tokens, pos: 0 };
        parser.parse_query()
    }

    fn current(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn advance(&mut self) {
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
    }

    fn expect(&mut self, expected: Token) -> Result<(), ParseError> {
        if self.current() == &expected {
            self.advance();
            Ok(())
        } else {
            Err(ParseError::UnexpectedToken {
                expected: format!("{:?}", expected),
                found: format!("{:?}", self.current()),
            })
        }
    }

    fn parse_query(&mut self) -> Result<SqlQuery, ParseError> {
        self.expect(Token::Select)?;

        // Parse SELECT expressions
        let select = self.parse_select_list()?;

        // Parse FROM
        self.expect(Token::From)?;
        let from = self.parse_identifier()?;

        // Parse optional WHERE
        let where_clause = if self.current() == &Token::Where {
            self.advance();
            Some(self.parse_where_clause()?)
        } else {
            None
        };

        // Parse optional ORDER BY
        let order_by = if self.current() == &Token::OrderBy {
            self.advance();
            Some(self.parse_order_by()?)
        } else {
            None
        };

        // Parse optional LIMIT
        let limit = if self.current() == &Token::Limit {
            self.advance();
            Some(self.parse_integer()? as usize)
        } else {
            None
        };

        // Parse optional OFFSET
        let offset = if self.current() == &Token::Offset {
            self.advance();
            Some(self.parse_integer()? as usize)
        } else {
            None
        };

        Ok(SqlQuery {
            select,
            from,
            where_clause,
            order_by,
            limit,
            offset,
        })
    }

    fn parse_select_list(&mut self) -> Result<Vec<SelectExpr>, ParseError> {
        let mut exprs = Vec::new();

        loop {
            let expr = self.parse_select_expr()?;
            exprs.push(expr);

            if self.current() == &Token::Comma {
                self.advance();
            } else {
                break;
            }
        }

        Ok(exprs)
    }

    fn parse_select_expr(&mut self) -> Result<SelectExpr, ParseError> {
        match self.current() {
            Token::Star => {
                self.advance();
                Ok(SelectExpr::All)
            }
            Token::Count | Token::Sum | Token::Avg | Token::Min | Token::Max => {
                let func = match self.current() {
                    Token::Count => AggregateFunc::Count,
                    Token::Sum => AggregateFunc::Sum,
                    Token::Avg => AggregateFunc::Avg,
                    Token::Min => AggregateFunc::Min,
                    Token::Max => AggregateFunc::Max,
                    _ => unreachable!(),
                };
                self.advance();
                self.expect(Token::LeftParen)?;
                
                let column = if self.current() == &Token::Star {
                    self.advance();
                    "*".to_string()
                } else {
                    self.parse_identifier()?
                };
                
                self.expect(Token::RightParen)?;
                Ok(SelectExpr::Aggregate { func, column })
            }
            Token::Identifier(_) => {
                let name = self.parse_identifier()?;
                Ok(SelectExpr::Column(name))
            }
            Token::Integer(n) => {
                let n = *n;
                self.advance();
                Ok(SelectExpr::Literal(Value::Integer(n)))
            }
            Token::String(s) => {
                let s = s.clone();
                self.advance();
                Ok(SelectExpr::Literal(Value::String(s)))
            }
            _ => Err(ParseError::UnexpectedToken {
                expected: "column name or expression".to_string(),
                found: format!("{:?}", self.current()),
            }),
        }
    }

    fn parse_identifier(&mut self) -> Result<String, ParseError> {
        match self.current() {
            Token::Identifier(name) => {
                let name = name.clone();
                self.advance();
                Ok(name)
            }
            _ => Err(ParseError::UnexpectedToken {
                expected: "identifier".to_string(),
                found: format!("{:?}", self.current()),
            }),
        }
    }

    fn parse_integer(&mut self) -> Result<i64, ParseError> {
        match self.current() {
            Token::Integer(n) => {
                let n = *n;
                self.advance();
                Ok(n)
            }
            _ => Err(ParseError::UnexpectedToken {
                expected: "integer".to_string(),
                found: format!("{:?}", self.current()),
            }),
        }
    }

    fn parse_where_clause(&mut self) -> Result<WhereClause, ParseError> {
        self.parse_or_expr()
    }

    fn parse_or_expr(&mut self) -> Result<WhereClause, ParseError> {
        let mut left = self.parse_and_expr()?;

        while self.current() == &Token::Or {
            self.advance();
            let right = self.parse_and_expr()?;
            left = WhereClause::Logical {
                left: Box::new(left),
                op: LogicalOp::Or,
                right: Box::new(right),
            };
        }

        Ok(left)
    }

    fn parse_and_expr(&mut self) -> Result<WhereClause, ParseError> {
        let mut left = self.parse_not_expr()?;

        while self.current() == &Token::And {
            self.advance();
            let right = self.parse_not_expr()?;
            left = WhereClause::Logical {
                left: Box::new(left),
                op: LogicalOp::And,
                right: Box::new(right),
            };
        }

        Ok(left)
    }

    fn parse_not_expr(&mut self) -> Result<WhereClause, ParseError> {
        if self.current() == &Token::Not {
            self.advance();
            let inner = self.parse_not_expr()?;
            Ok(WhereClause::Not(Box::new(inner)))
        } else {
            self.parse_primary_condition()
        }
    }

    fn parse_primary_condition(&mut self) -> Result<WhereClause, ParseError> {
        // Handle parentheses
        if self.current() == &Token::LeftParen {
            self.advance();
            let inner = self.parse_where_clause()?;
            self.expect(Token::RightParen)?;
            return Ok(inner);
        }

        // Handle TRUE/FALSE literals
        if self.current() == &Token::True {
            self.advance();
            return Ok(WhereClause::True);
        }

        // Parse comparison: value op value
        let left = self.parse_value()?;
        let operator = self.parse_operator()?;
        let right = self.parse_value()?;

        Ok(WhereClause::Condition(Condition::new(left, operator, right)))
    }

    fn parse_value(&mut self) -> Result<Value, ParseError> {
        match self.current() {
            Token::Identifier(name) => {
                let name = name.clone();
                self.advance();
                Ok(Value::Column(name))
            }
            Token::Integer(n) => {
                let n = *n;
                self.advance();
                Ok(Value::Integer(n))
            }
            Token::Float(f) => {
                let f = *f;
                self.advance();
                // Convert to fixed-point with 6 decimal places
                Ok(Value::Decimal {
                    value: (f * 1_000_000.0).round() as i64,
                    precision: 6,
                })
            }
            Token::String(s) => {
                let s = s.clone();
                self.advance();
                Ok(Value::String(s))
            }
            Token::True => {
                self.advance();
                Ok(Value::Boolean(true))
            }
            Token::False => {
                self.advance();
                Ok(Value::Boolean(false))
            }
            Token::Null => {
                self.advance();
                Ok(Value::Null)
            }
            _ => Err(ParseError::UnexpectedToken {
                expected: "value".to_string(),
                found: format!("{:?}", self.current()),
            }),
        }
    }

    fn parse_operator(&mut self) -> Result<Operator, ParseError> {
        let op = match self.current() {
            Token::Eq => Operator::Eq,
            Token::Ne => Operator::Ne,
            Token::Lt => Operator::Lt,
            Token::Le => Operator::Le,
            Token::Gt => Operator::Gt,
            Token::Ge => Operator::Ge,
            _ => {
                return Err(ParseError::UnexpectedToken {
                    expected: "comparison operator".to_string(),
                    found: format!("{:?}", self.current()),
                });
            }
        };
        self.advance();
        Ok(op)
    }

    fn parse_order_by(&mut self) -> Result<Vec<OrderBy>, ParseError> {
        let mut orders = Vec::new();

        loop {
            let column = self.parse_identifier()?;
            let direction = match self.current() {
                Token::Asc => {
                    self.advance();
                    OrderDirection::Asc
                }
                Token::Desc => {
                    self.advance();
                    OrderDirection::Desc
                }
                _ => OrderDirection::Asc, // Default
            };

            orders.push(OrderBy { column, direction });

            if self.current() == &Token::Comma {
                self.advance();
            } else {
                break;
            }
        }

        Ok(orders)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_select() {
        let query = SqlParser::parse("SELECT * FROM users").unwrap();
        assert_eq!(query.from, "users");
        assert_eq!(query.select.len(), 1);
        assert!(matches!(query.select[0], SelectExpr::All));
    }

    #[test]
    fn test_parse_select_columns() {
        let query = SqlParser::parse("SELECT name, age FROM users").unwrap();
        assert_eq!(query.from, "users");
        assert_eq!(query.select.len(), 2);
        assert!(matches!(&query.select[0], SelectExpr::Column(n) if n == "name"));
        assert!(matches!(&query.select[1], SelectExpr::Column(n) if n == "age"));
    }

    #[test]
    fn test_parse_where_eq() {
        let query = SqlParser::parse("SELECT * FROM users WHERE age = 25").unwrap();
        let where_clause = query.where_clause.unwrap();
        
        if let WhereClause::Condition(cond) = where_clause {
            assert!(matches!(cond.left, Value::Column(ref n) if n == "age"));
            assert_eq!(cond.operator, Operator::Eq);
            assert!(matches!(cond.right, Value::Integer(25)));
        } else {
            panic!("Expected simple condition");
        }
    }

    #[test]
    fn test_parse_where_comparison() {
        let query = SqlParser::parse("SELECT salary FROM employees WHERE age > 18").unwrap();
        let where_clause = query.where_clause.unwrap();
        
        if let WhereClause::Condition(cond) = where_clause {
            assert_eq!(cond.operator, Operator::Gt);
        } else {
            panic!("Expected simple condition");
        }
    }

    #[test]
    fn test_parse_where_and() {
        let query = SqlParser::parse(
            "SELECT * FROM users WHERE age > 18 AND salary >= 50000"
        ).unwrap();
        
        let where_clause = query.where_clause.unwrap();
        
        if let WhereClause::Logical { op, .. } = where_clause {
            assert_eq!(op, LogicalOp::And);
        } else {
            panic!("Expected logical AND");
        }
    }

    #[test]
    fn test_parse_where_or() {
        let query = SqlParser::parse(
            "SELECT * FROM users WHERE status = 'active' OR role = 'admin'"
        ).unwrap();
        
        let where_clause = query.where_clause.unwrap();
        
        if let WhereClause::Logical { op, .. } = where_clause {
            assert_eq!(op, LogicalOp::Or);
        } else {
            panic!("Expected logical OR");
        }
    }

    #[test]
    fn test_parse_aggregation() {
        let query = SqlParser::parse("SELECT COUNT(*), SUM(salary) FROM employees").unwrap();
        
        assert_eq!(query.select.len(), 2);
        assert!(matches!(&query.select[0], SelectExpr::Aggregate { func: AggregateFunc::Count, .. }));
        assert!(matches!(&query.select[1], SelectExpr::Aggregate { func: AggregateFunc::Sum, column } if column == "salary"));
    }

    #[test]
    fn test_parse_limit_offset() {
        let query = SqlParser::parse("SELECT * FROM users LIMIT 10 OFFSET 20").unwrap();
        
        assert_eq!(query.limit, Some(10));
        assert_eq!(query.offset, Some(20));
    }

    #[test]
    fn test_parse_order_by() {
        let query = SqlParser::parse("SELECT * FROM users ORDER BY age DESC, name ASC").unwrap();
        
        let order_by = query.order_by.unwrap();
        assert_eq!(order_by.len(), 2);
        assert_eq!(order_by[0].column, "age");
        assert_eq!(order_by[0].direction, OrderDirection::Desc);
        assert_eq!(order_by[1].column, "name");
        assert_eq!(order_by[1].direction, OrderDirection::Asc);
    }

    #[test]
    fn test_parse_complex_query() {
        let sql = "SELECT name, salary FROM employees WHERE (age >= 25 AND age <= 65) AND salary > 30000 ORDER BY salary DESC LIMIT 100";
        let query = SqlParser::parse(sql).unwrap();
        
        assert_eq!(query.from, "employees");
        assert_eq!(query.select.len(), 2);
        assert!(query.where_clause.is_some());
        assert!(query.order_by.is_some());
        assert_eq!(query.limit, Some(100));
    }

    #[test]
    fn test_parse_string_comparison() {
        let query = SqlParser::parse("SELECT * FROM users WHERE name = 'Alice'").unwrap();
        
        if let Some(WhereClause::Condition(cond)) = query.where_clause {
            assert!(matches!(cond.right, Value::String(ref s) if s == "Alice"));
        } else {
            panic!("Expected string condition");
        }
    }

    #[test]
    fn test_parse_not() {
        let query = SqlParser::parse("SELECT * FROM users WHERE NOT active = true").unwrap();
        
        if let Some(WhereClause::Not(_)) = query.where_clause {
            // OK
        } else {
            panic!("Expected NOT clause");
        }
    }

    #[test]
    fn test_parse_error_missing_from() {
        let result = SqlParser::parse("SELECT * users");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_error_unclosed_string() {
        let result = SqlParser::parse("SELECT * FROM users WHERE name = 'Alice");
        assert!(result.is_err());
    }
}

