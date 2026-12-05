//! DAIS CLI binary (`dais`).

use std::env;
use std::process;

use dais_proxy::restore_table_sql;

fn print_help() {
    println!("dais 0.1.0 - Delete firewall and selective undo layer for AI agents on PostgreSQL");
    println!();
    println!("USAGE:");
    println!("    dais <COMMAND> [OPTIONS]");
    println!();
    println!("COMMANDS:");
    println!("    init           Initialize DAIS for a database and workspace");
    println!("    approve        Approve a held statement");
    println!("    reject         Reject a held statement");
    println!("    undo           Preview or apply selective undo");
    println!("    restore-table  Restore a soft-dropped table from dais_quarantine");
    println!("    history        Show recent agent sessions and changes");
    println!("    kill           Terminate agent sessions");
    println!("    lockdown       Toggle emergency lockdown");
    println!("    verify         Verify signed receipt chains offline");
    println!("    report         Generate summary report");
    println!("    hook           Run shell-command guard hook");
    println!();
    println!("OPTIONS:");
    println!("    -h, --help     Print help information");
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }

    match args[0].as_str() {
        "restore-table" => {
            if let Err(err) = run_restore_table(&args[1..]).await {
                eprintln!("dais restore-table: {err}");
                process::exit(1);
            }
        }
        other => {
            eprintln!("dais: command '{other}' is not yet implemented");
            process::exit(1);
        }
    }
}

async fn run_restore_table(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err(
            "usage: dais restore-table <quarantined_name> [--schema <schema>] [--table <table>] [--dry-run]"
                .into(),
        );
    }

    let quarantined_name = &args[0];
    let mut target_schema: Option<String> = None;
    let mut target_table: Option<String> = None;
    let mut dry_run = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--schema" => {
                i += 1;
                target_schema = Some(
                    args.get(i)
                        .ok_or_else(|| "--schema requires a value".to_string())?
                        .clone(),
                );
            }
            "--table" => {
                i += 1;
                target_table = Some(
                    args.get(i)
                        .ok_or_else(|| "--table requires a value".to_string())?
                        .clone(),
                );
            }
            "--dry-run" => dry_run = true,
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    let sql = restore_table_sql(
        quarantined_name,
        target_schema.as_deref(),
        target_table.as_deref(),
    )
    .map_err(|e| e.to_string())?;

    if dry_run {
        println!("{sql}");
        return Ok(());
    }

    let db_url = env::var("DAIS_DATABASE_URL")
        .or_else(|_| env::var("DATABASE_URL"))
        .map_err(|_| {
            "set DAIS_DATABASE_URL or DATABASE_URL to restore the table (or pass --dry-run)"
                .to_string()
        })?;

    let (client, conn) = tokio_postgres::connect(&db_url, tokio_postgres::NoTls)
        .await
        .map_err(|e| format!("failed to connect to PostgreSQL: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    client
        .batch_execute(&sql)
        .await
        .map_err(|e| format!("failed to restore table '{quarantined_name}': {e}"))?;

    println!("Restored '{quarantined_name}' successfully.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_table_dry_run_builds_sql() {
        let sql = restore_table_sql("public__orders__1765000000", None, None).unwrap();
        assert!(sql.contains(
            "ALTER TABLE \"dais_quarantine\".\"public__orders__1765000000\" RENAME TO \"orders\";"
        ));
        assert!(sql.contains("ALTER TABLE \"dais_quarantine\".\"orders\" SET SCHEMA \"public\";"));
    }
}
