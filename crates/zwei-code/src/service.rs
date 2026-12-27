//! `Finding.service` of the Code Rules that are about one service.
//!
//! The word comes from the Rule and the text its pattern matched, never from
//! evidence, which is masked and cut.

/// The service word for a match `text` of the Rule `rule_id`; `None` for
/// every other Rule and for services without a word (RabbitMQ, CouchDB, …).
pub(crate) fn of_match(rule_id: &str, text: &str) -> Option<&'static str> {
    match rule_id {
        "secrets.database_url_password" => of_scheme(text),
        "config.compose_db_port_public" => of_container_port(text),
        "config.compose_ollama_port_public" => Some("ollama"),
        "config.default_credentials" | "config.compose_auth_disabled" => of_variable(text),
        _ => None,
    }
}

/// By the URL scheme, in any letter case.
fn of_scheme(url: &str) -> Option<&'static str> {
    let (scheme, _) = url.split_once("://")?;
    match scheme.to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" => Some("postgres"),
        "mysql" | "mariadb" => Some("mysql"),
        "mongodb" | "mongodb+srv" => Some("mongodb"),
        "redis" | "rediss" => Some("redis"),
        _ => None,
    }
}

/// By the container port of one Compose `ports:` list item: the last number,
/// before `/tcp` and a comment.
fn of_container_port(item: &str) -> Option<&'static str> {
    let item = item.split('#').next()?;
    let last = item.rsplit(':').next()?;
    match last.trim_matches(|c: char| !c.is_ascii_digit()) {
        "5432" => Some("postgres"),
        "3306" => Some("mysql"),
        "27017" => Some("mongodb"),
        "6379" => Some("redis"),
        "9200" => Some("elasticsearch"),
        "11211" => Some("memcached"),
        _ => None,
    }
}

/// By the variable a Compose or `.env` line sets, never by its value.
fn of_variable(line: &str) -> Option<&'static str> {
    const PREFIXES: [(&str, &str); 5] = [
        ("POSTGRES_", "postgres"),
        ("MYSQL_", "mysql"),
        ("MARIADB_", "mysql"),
        ("MONGO_", "mongodb"),
        ("xpack.security", "elasticsearch"),
    ];
    let name = line.trim_start_matches([' ', '\t', '-', '"', '\'']);
    PREFIXES
        .iter()
        .find(|(prefix, _)| name.starts_with(prefix))
        .map(|(_, service)| *service)
}
