// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The SQLite workloads cladefs's databases are measured by (TASK-298), one copy of them for every
//! side of a comparison, each run on a connection to an empty database ([`run`]):
//!
//! - `commit`: transactions of one INSERT each, as an application logging events does;
//! - `bulk`: one transaction loading the table the rest read and update;
//! - `update`: transactions of one UPDATE of a random row each;
//! - `batch`: transactions of 500 UPDATEs of random rows each;
//! - `read`: SELECTs of one random row each, outside transactions;
//! - `scan (rows)`: a sum over every row, three times.
//!
//! Each makes a [`Row`] of a markdown table ([`HEADER`]), which it reads back too ([`Row`]'s
//! `FromStr`): so that a side that measures in another process, a VM's guest, says its rows on its
//! standard output and the side that reports them reads them there.
//!
//! sqlite_cladefs's `sqlite-bench` runs them against SQLite's unix VFS on the host's disk; the guest
//! tests' `sqlite-xfs-dax-disk` through sqlite_cladefs's VFS on the host and in a VM on XFS with DAX.

use rusqlite::{Connection, params};
use std::fmt;
use std::str::FromStr;
use std::time::{Duration, Instant};

const PAYLOAD: usize = 100;
const ROWS: i64 = 100_000;
const COMMITS: usize = 2_000;
const UPDATES: usize = 2_000;
const BATCHES: usize = 100;
const BATCH: usize = 500;
const READS: usize = 50_000;
const SCANS: usize = 3;

/// The table [`Row`]s are the rows of: its header and the line under it.
pub const HEADER: &str = "| config | workload | ops | seconds | ops/s | p50 µs | p99 µs |\n\
                          |---|---|---|---|---|---|---|";

/// What a workload took on a configuration: how many operations in how many seconds, and, for a
/// workload that timed each transaction, their median and 99th percentile.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub config: String,
    pub workload: String,
    pub ops: usize,
    pub seconds: f64,
    /// The median transaction's microseconds, if it timed them.
    pub p50_us: Option<f64>,
    /// The 99th percentile's.
    pub p99_us: Option<f64>,
}

impl Row {
    /// Operations a second.
    pub fn ops_per_sec(&self) -> f64 {
        self.ops as f64 / self.seconds
    }
}

impl fmt::Display for Row {
    /// The row of the table [`HEADER`] heads.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let micros = |us: Option<f64>| us.map_or(String::new(), |us| format!("{us:.0}"));
        write!(
            f,
            "| {} | {} | {} | {:.6} | {:.0} | {} | {} |",
            self.config,
            self.workload,
            self.ops,
            self.seconds,
            self.ops_per_sec(),
            micros(self.p50_us),
            micros(self.p99_us),
        )
    }
}

/// What a line said that isn't a [`Row`].
#[derive(Debug)]
pub struct NotARow(pub String);

impl fmt::Display for NotARow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a row of the SQLite workloads' table: {:?}", self.0)
    }
}

impl std::error::Error for NotARow {}

impl FromStr for Row {
    type Err = NotARow;

    /// The row a line [`Row`]'s `Display` wrote says; its ops/s, made of its others, left out. A
    /// line that says nothing a row could, read from another process's output (a VM's console),
    /// is refused: no configuration or workload, no operations, a time not a positive number.
    fn from_str(line: &str) -> Result<Row, NotARow> {
        let not = || NotARow(line.to_owned());
        let positive = |cell: &str| match cell.parse::<f64>() {
            Ok(value) if value.is_finite() && value > 0.0 => Ok(value),
            _ => Err(not()),
        };
        let inner =
            line.strip_prefix("| ").and_then(|line| line.strip_suffix(" |")).ok_or_else(not)?;
        let cells: Vec<&str> = inner.split(" | ").map(str::trim).collect();
        let [config, workload, ops, seconds, _per_sec, p50, p99] = cells[..] else {
            return Err(not());
        };
        if config.is_empty() || workload.is_empty() {
            return Err(not());
        }
        let micros = |cell: &str| match cell {
            "" => Ok(None),
            cell => positive(cell).map(Some),
        };
        Ok(Row {
            config: config.to_owned(),
            workload: workload.to_owned(),
            ops: ops.parse().ok().filter(|&ops| ops > 0).ok_or_else(not)?,
            seconds: positive(seconds)?,
            p50_us: micros(p50)?,
            p99_us: micros(p99)?,
        })
    }
}

/// What a workload took: how many operations, how long, and each transaction's time if it timed
/// them.
struct Measured {
    ops: usize,
    total: Duration,
    latencies: Vec<Duration>,
}

impl Measured {
    fn row(mut self, config: &str, workload: &str) -> Row {
        self.latencies.sort();
        let at = |q: f64| {
            let last = self.latencies.len().checked_sub(1)?;
            Some(self.latencies[(last as f64 * q) as usize].as_secs_f64() * 1e6)
        };
        Row {
            config: config.to_owned(),
            workload: workload.to_owned(),
            ops: self.ops,
            seconds: self.total.as_secs_f64(),
            p50_us: at(0.5),
            p99_us: at(0.99),
        }
    }
}

/// A random number generator, the same for every configuration (xorshift).
struct Keys(u64);

impl Keys {
    fn next(&mut self, below: i64) -> i64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below as u64) as i64
    }
}

/// Times `count` transactions, each what `one` does with its index.
fn timed(count: usize, mut one: impl FnMut(usize)) -> Measured {
    let mut latencies = Vec::with_capacity(count);
    let start = Instant::now();
    for index in 0..count {
        let began = Instant::now();
        one(index);
        latencies.push(began.elapsed());
    }
    Measured { ops: count, total: start.elapsed(), latencies }
}

/// Times `ops` operations `all` does at once.
fn untimed(ops: usize, all: impl FnOnce()) -> Measured {
    let start = Instant::now();
    all();
    Measured { ops, total: start.elapsed(), latencies: Vec::new() }
}

/// Runs every workload on `connection`, to an empty database, configuration `config`, their counts
/// `scale` times the defaults, giving `report` each one's row as it is done.
pub fn run(config: &str, connection: &Connection, scale: usize, mut report: impl FnMut(Row)) {
    let mut keys = Keys(0x9e37_79b9_7f4a_7c15);
    let payload = vec![7u8; PAYLOAD];
    connection
        .execute_batch(
            "CREATE TABLE log (id INTEGER PRIMARY KEY, v BLOB);
             CREATE TABLE t (k INTEGER PRIMARY KEY, v BLOB)",
        )
        .unwrap();

    let commits = timed(COMMITS * scale, |_| {
        connection.execute("INSERT INTO log (v) VALUES (?1)", params![payload]).unwrap();
    });
    report(commits.row(config, "commit"));

    let rows = ROWS * scale as i64;
    let bulk = untimed(rows as usize, || {
        let transaction = connection.unchecked_transaction().unwrap();
        {
            let mut insert = transaction.prepare("INSERT INTO t VALUES (?1, ?2)").unwrap();
            for k in 0..rows {
                insert.execute(params![k, payload]).unwrap();
            }
        }
        transaction.commit().unwrap();
    });
    report(bulk.row(config, "bulk"));

    let mut update = connection.prepare("UPDATE t SET v = ?2 WHERE k = ?1").unwrap();
    let updates = timed(UPDATES * scale, |index| {
        let v = vec![index as u8; PAYLOAD];
        update.execute(params![keys.next(rows), v]).unwrap();
    });
    report(updates.row(config, "update"));

    let batches = timed(BATCHES * scale, |index| {
        let transaction = connection.unchecked_transaction().unwrap();
        {
            let mut update =
                transaction.prepare_cached("UPDATE t SET v = ?2 WHERE k = ?1").unwrap();
            for _ in 0..BATCH {
                update.execute(params![keys.next(rows), vec![index as u8; PAYLOAD]]).unwrap();
            }
        }
        transaction.commit().unwrap();
    });
    report(batches.row(config, "batch"));

    let mut select = connection.prepare("SELECT length(v) FROM t WHERE k = ?1").unwrap();
    let reads = untimed(READS * scale, || {
        for _ in 0..READS * scale {
            let len: i64 = select.query_row(params![keys.next(rows)], |row| row.get(0)).unwrap();
            assert_eq!(len, PAYLOAD as i64);
        }
    });
    report(reads.row(config, "read"));

    let scans = untimed(SCANS * rows as usize, || {
        for _ in 0..SCANS {
            let sum: i64 =
                connection.query_row("SELECT sum(length(v)) FROM t", [], |row| row.get(0)).unwrap();
            assert_eq!(sum, rows * PAYLOAD as i64);
        }
    });
    report(scans.row(config, "scan (rows)"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(p50_us: Option<f64>, p99_us: Option<f64>) -> Row {
        Row {
            config: "vm-wal-full".to_owned(),
            workload: "scan (rows)".to_owned(),
            ops: 300_000,
            seconds: 0.065_123,
            p50_us,
            p99_us,
        }
    }

    /// What a side prints is what the other reads, with or without latencies, and every line that
    /// says no row is refused: the edges of each cell, the shapes a torn console line takes.
    #[test]
    fn rows_read_back_and_malformed_lines_are_refused() {
        for written in [row(None, None), row(Some(183.0), Some(3464.0)), row(Some(1.0), None)] {
            assert_eq!(written.to_string().parse::<Row>().unwrap(), written);
        }
        let max = format!("| a | b | {} | 1 | 1 |  |  |", usize::MAX);
        assert_eq!(max.parse::<Row>().unwrap().ops, usize::MAX);
        let past = format!("| a | b | {}0 | 1 | 1 |  |  |", usize::MAX);
        for line in [
            "",
            "|",
            "| |",
            "OK",
            "| a | b | 1 | 1 | 1 | |",
            "| a | b | 1 | 1 | 1 | 1 | 1 | 1 |",
            "| a | b | 1 | 1 | 1 | 1 | 1",
            "a | b | 1 | 1 | 1 | 1 | 1 |",
            "|  | b | 1 | 1 | 1 |  |  |",
            "| a |  | 1 | 1 | 1 |  |  |",
            "| a | b | 0 | 1 | 1 |  |  |",
            "| a | b | -1 | 1 | 1 |  |  |",
            "| a | b | x | 1 | 1 |  |  |",
            &past,
            "| a | b | 1 | 0 | 1 |  |  |",
            "| a | b | 1 | -0.5 | 1 |  |  |",
            "| a | b | 1 | NaN | 1 |  |  |",
            "| a | b | 1 | inf | 1 |  |  |",
            "| a | b | 1 | 1 | 1 | 0 | 1 |",
            "| a | b | 1 | 1 | 1 | 1 | NaN |",
            "| a | b | 1 | 1 | 1 | µs | 1 |",
        ] {
            assert!(line.parse::<Row>().is_err(), "{line:?} read as a row");
        }
    }
}
