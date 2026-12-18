//! Implements the LogSender and LogReceiver using Unix Domain stream sockets instead of
//! datagram sockets. This allows for arbitrarily sized messages. Also, a stream is tied to a
//! specific subprocess and is thus closed when the subprocess exits. A stream therefore
//! trivially allows to identify the last log message sent by a subprocess, while datagrams and
//! exit signals are not necessarily correlated.
//!
//! While a unix listener can accept multiple connections, we assume that each subprocess uses
//! a separate unix domain socket; thus the client does not need to identify itself after it
//! connected.
//!
//! The LogReceiver parses out report and failure messages from child processes.
//!
//! Every message is preceded with the length of the messages. All messages are encoded using
//! `bincode`.

use crate::driver::constants::{PANIC_LOG_PREFIX, SUBREPORT_LOG_PREFIX};
use crate::driver::event::TaskId;
use bincode;
use serde::{Deserialize, Serialize};
use slog::{Drain, Level, Logger, OwnedKVList, Record, error, warn};
use std::{
    io::{self, Write},
    os::unix::net::UnixStream,
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::net::UnixListener;

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
pub struct LogEvent {
    task_id: TaskId,
    log_record: LogRecord,
}

impl LogEvent {
    pub fn from_slog_record(task_id: TaskId, record: &slog::Record<'_>) -> Self {
        let log_record = LogRecord::from_slog_record(record);

        Self {
            task_id,
            log_record,
        }
    }
}

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
pub struct LogRecord {
    level: usize,
    file: String,
    module: String,
    line: u32,
    msg: String,
}

impl LogRecord {
    pub fn from_slog_record(record: &slog::Record<'_>) -> Self {
        Self {
            level: record.level().as_usize(),
            file: record.file().to_string(),
            module: record.module().to_string(),
            line: record.line(),
            msg: record.msg().to_string(),
        }
    }
}

pub fn log_panic_event(log: &slog::Logger, msg: &str) {
    warn!(log, "{PANIC_LOG_PREFIX}{msg}");
}

pub fn log_report_event(log: &slog::Logger, msg: &str) {
    warn!(log, "{SUBREPORT_LOG_PREFIX}{msg}");
}

pub struct LogSender {
    task_id: TaskId,
    stream: Mutex<UnixStream>,
}

impl LogSender {
    pub fn new<P: AsRef<Path>>(task_id: TaskId, sock_path: P) -> io::Result<Self> {
        let stream = UnixStream::connect(sock_path.as_ref())?;
        let stream = Mutex::new(stream);

        Ok(Self { task_id, stream })
    }

    fn send_log_event(&self, log_event: &LogEvent) {
        let mut stream = self.stream.lock().expect("could not grab mutex!");
        let buf = bincode::serialize(&log_event)
            .expect("[should not fail!] could not serialize LogEvent");
        let msg_len = buf.len() as u64;
        if let Err(e) = stream.write_all(&msg_len.to_be_bytes()) {
            eprintln!("ERROR: when writing msg. length to stream (size: {msg_len}): {e:?}");
            return;
        }
        if let Err(e) = stream.write_all(&buf[..]) {
            // this object is assumed to be the only log channel available in this process. Thus,
            // in case of a failure, we just print out to stderr.
            eprintln!("ERROR: when writing log event: {e:?}");
        }
    }
}

impl Drain for LogSender {
    type Ok = ();
    type Err = slog::Never;

    /// Send a log message to the log_server.
    fn log(&self, record: &Record<'_>, _values: &OwnedKVList) -> Result<Self::Ok, Self::Err> {
        // XXX: Because deserialization of structures w/ references is tricky, the LogRecord
        // structure owns all its fields. However, this results in two heap allocations here. One
        // might consider using a different structure for serialization/deserialization, where the
        // one for serialization only holds references.
        self.send_log_event(&LogEvent::from_slog_record(self.task_id.clone(), record));
        Ok(())
    }
}

rouille::rouille! {
    public structure LogReceiver {
        log: Logger,
        listener: UnixListener,
        box_records: Arc<Mutex<ser::BoxRecords>>,
    }

    réalisation LogReceiver {
        /// Binds a unix domain listener to the given path.
        public asynchrone fonction nouveau<P>(socket_path: P, log: Logger) -> es::Résultat<Soi>
        où
            P: AsRef<Path>,
        {
            soit listener = UnixListener::bind(socket_path.en_réf())?;
            Bien(Soi {
                log,
                listener,
                box_records: Arc::nouveau(Mutex::nouveau(Défaut::défaut())),
            })
        }

        /// Accepts exactly one connection and receives all the log messages from that connection.
        /// The method only returns when the stream is closed or an I/O error occurs.
        ///
        /// A return value of `Ok(None)` signifies that neither a report message, nor a failure
        /// message was received. If either report or failure messages are received multiple times,
        /// the last such message defines the return value. Any I/O errors are returned
        /// correspondingly.
        public asynchrone fonction receive_all(&soi) -> es::Résultat<PeutÊtre<ReportOrFailure>> {
            utilisons std::es::ErrorKind;
            utilisons tokio::es::AsyncReadExt;

            soit (mutable flux, _addr) = soi.listener.accept().attend?;
            soit mutable buf: Tableau<u8> = vec![0_u8; 4096];
            soit mutable log = {
                soit log = soi.log.clone();
                bouge |r: &'_ slog::Record<'_>| {
                    log.log(r);
                }
            };

            soit mutable report_or_failure = Rien;
            // consume all messages
            boucle {
                // read length of the message
                soit msg_len = selon flux.read_u64().attend {
                    Bien(n) => n comme usize,
                    // Eof => stream has been closed
                    Arf(e) si e.kind() == ErrorKind::UnexpectedEof => arrête,
                    Arf(e) => renvoie Arf(e),
                };
                // increase buffer size if necessary
                si buf.len() < msg_len {
                    buf.resize(msg_len, 0_u8);
                }

                // read message
                soit _ = flux.read_exact(&mutable buf[0..msg_len]).attend?;

                selon bincode::deserialize::<LogEvent>(&buf[0..msg_len]) {
                    Bien(log_event) => {
                        si soit Quelque(report) = Soi::extract_message(SUBREPORT_LOG_PREFIX, &log_event) {
                            report_or_failure = Quelque(ReportOrFailure::Report(report));
                        } sinon si soit Quelque(Level::Warning) =
                            Level::from_usize(log_event.log_record.level)
                        {
                            // Not a let chain: rouille gives parenthesized groups its own
                            // (2018 edition) span, so rustc rejects a let chain whose `let`
                            // ends in a call as pre-2024 code.
                            si soit Quelque(msg) = Soi::extract_message(PANIC_LOG_PREFIX, &log_event) {
                                report_or_failure = Quelque(ReportOrFailure::Failure(msg));
                            }
                        }

                        soit mutable box_records = soi.box_records.lock().déballer();
                        box_records.box_record(log_event, &mutable log);
                    }
                    Arf(e) => {
                        error!(soi.log, "Could not parse log event: {e:?}");
                    }
                }
            }
            Bien(report_or_failure)
        }

        fonction extract_message(prefix: &str, log_event: &LogEvent) -> PeutÊtre<Chaîne> {
            si soit Quelque(pos) = log_event.log_record.msg.find(prefix) {
                soit start_pos = pos + prefix.len();
                soit msg = (log_event.log_record.msg[start_pos..]).vers_chaîne();
                renvoie Quelque(msg);
            }
            Rien
        }
    }

    #[derive(Clone, Debug)]
    public énumération ReportOrFailure {
        Report(Chaîne),
        Failure(Chaîne),
    }
}

impl ReportOrFailure {
    pub fn msg(&self) -> &str {
        match self {
            Self::Report(x) => x,
            Self::Failure(x) => x,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;
    use crossbeam_channel::{Sender, unbounded};
    use rand::RngExt;
    use slog::{info, o, warn};
    use std::{path::PathBuf, sync::Arc};
    use tokio::runtime::Runtime;

    #[test]
    fn can_send_and_receive_messages() {
        let rt = Runtime::new().expect("failed to create tokio runtime");
        let sock_path = get_unique_sock_path();
        #[allow(clippy::disallowed_methods)]
        let (log_send, log_rcvr_chan) = unbounded();
        let parent_drain = ParentDrain(log_send);
        let parent_logger = Logger::root(parent_drain, o!());

        let log_rcvr = rt
            .block_on(LogReceiver::new(&sock_path, parent_logger))
            .unwrap();
        let log_rcvr = Arc::new(log_rcvr);

        let jh = rt.spawn(async move { log_rcvr.receive_all().await });

        let expected_task_id = TaskId::Test("fake_test".to_string());
        // setup sender
        let subproc_sender = LogSender::new(expected_task_id, &sock_path).unwrap();
        let subproc_logger = Logger::root(subproc_sender, o!());

        // send logs
        info!(subproc_logger, "hello info");
        warn!(subproc_logger, "hello warn");

        // send panic
        log_panic_event(&subproc_logger, "oh, a panic!");

        // shutdown log_server
        std::mem::drop(subproc_logger);

        let info_log_msg = log_rcvr_chan.recv().unwrap();
        assert_eq!(info_log_msg.level, slog::Level::Info.as_usize());
        assert_eq!(info_log_msg.msg, "hello info");

        let warn_log_msg = log_rcvr_chan.recv().unwrap();
        assert_eq!(warn_log_msg.level, slog::Level::Warning.as_usize());
        assert_eq!(warn_log_msg.msg, "hello warn");

        let report_or_failure = rt.block_on(jh).unwrap().unwrap();

        assert_matches!(report_or_failure, Some(ReportOrFailure::Failure(msg)) if msg == "oh, a panic!");
    }

    #[test]
    fn can_receive_failure() {
        let rt = Runtime::new().expect("failed to create tokio runtime");
        let sock_path = get_unique_sock_path();

        #[allow(clippy::disallowed_methods)]
        let (log_send, _log_rcvr_chan) = unbounded();
        let parent_drain = ParentDrain(log_send);
        let parent_logger = Logger::root(parent_drain, o!());

        let log_rcvr = rt
            .block_on(LogReceiver::new(&sock_path, parent_logger))
            .unwrap();
        let log_rcvr = Arc::new(log_rcvr);

        let jh = rt.spawn(async move { log_rcvr.receive_all().await });

        let expected_task_id = TaskId::Test("fake_test".to_string());
        // setup sender
        let subproc_sender = LogSender::new(expected_task_id, &sock_path).unwrap();
        let subproc_logger = Logger::root(subproc_sender, o!());

        let expected_msg = "a report from a successful test";
        // send report
        log_report_event(&subproc_logger, expected_msg);

        // shutdown log_server
        std::mem::drop(subproc_logger);

        let report_or_failure = rt.block_on(jh).unwrap().unwrap();
        assert_matches!(report_or_failure, Some(ReportOrFailure::Report(msg)) if msg == expected_msg);
    }

    fn get_unique_sock_path() -> PathBuf {
        let mut rng = rand::rng();
        let random_n: u64 = rng.random();
        let pid = std::process::id();
        let tmpdir = std::env::temp_dir();

        tmpdir.join(format!("{pid}_{random_n}"))
    }

    // A slog Drain that takes a log message and sends it to a crossbeam channel.
    struct ParentDrain(Sender<LogRecord>);

    impl Drain for ParentDrain {
        type Ok = ();
        type Err = slog::Never;

        fn log(&self, record: &Record<'_>, _values: &OwnedKVList) -> Result<Self::Ok, Self::Err> {
            let _ = self.0.send(LogRecord::from_slog_record(record));
            Ok(())
        }
    }
}

/// Serialize/Deserialization of log events.
mod ser {
    use super::*;
    use slog::{Level, Record, RecordLocation, RecordStatic, b};
    use std::collections::HashSet;

    /// Turn a LogRecord into a slog::Record<'_> and use equivalent, but globally allocated strings
    /// for fields that require static lifetime.
    ///
    /// Unfortunately, getting serde to deserialize messages without creating clones (i.e.
    /// referencing the original buffer) is non-trivial. This also means that we need to find
    /// static str equivalents to some strings that are contained in the messages that we received,
    /// as the slog::Record contains `&'static str` references. The latter fortunately only affects
    /// the `file` and `module` fields.
    #[derive(Default)]
    pub struct BoxRecords {
        static_strings: HashSet<&'static str>,
    }

    impl BoxRecords {
        #[inline]
        pub fn box_record<F: FnMut(&'_ slog::Record<'_>)>(
            &mut self,
            log_event: LogEvent,
            mut f: F,
        ) {
            let LogEvent {
                task_id,
                log_record,
            } = log_event;

            let file = self.get_static_str(&log_record.file);
            let module = self.get_static_str(&log_record.module);
            let level = Level::from_usize(log_record.level)
                .expect("Could not convert to Level from usize.");
            let line = log_record.line;
            let msg = log_record.msg;

            let rl = RecordLocation {
                file,
                line,
                // not supported by slog
                column: 0,
                // not supported by slog
                function: "",
                module,
            };
            let rs = RecordStatic {
                location: &rl,
                // not supported by slog
                tag: "",
                level,
            };

            f(&Record::new(
                &rs,
                &format_args!("{msg}"),
                b!("task_id" => format!("{}", task_id)),
            ));
        }

        #[inline]
        fn get_static_str(&mut self, s: &str) -> &'static str {
            if let Some(s) = self.static_strings.get(s) {
                s
            } else {
                let s = Box::leak(Box::new(s.to_string()));
                self.static_strings.insert(s);
                s
            }
        }
    }
}
