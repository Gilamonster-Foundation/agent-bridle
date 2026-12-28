use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

/// A full pipe stays full throughout a healthy handoff. If a regression
/// blocks a writer, drain one pipeful so the fixture can collect its children.
pub struct PipeRescue {
    stop: Sender<()>,
    reader: JoinHandle<usize>,
    filled: usize,
}

impl PipeRescue {
    fn new(mut pipe: std::fs::File, filled: usize) -> Self {
        let (stop, receiver) = channel();
        let reader = std::thread::spawn(move || {
            let mut bytes = [0; 65536];
            let mut count = 0;
            if receiver.recv_timeout(Duration::from_secs(10)) == Err(RecvTimeoutError::Timeout) {
                // Let any blocked write finish. Keep the reader alive until
                // collection, then count everything that was actually written.
                count += pipe.read(&mut bytes).unwrap();
                let _ = receiver.recv();
            }
            loop {
                match pipe.read(&mut bytes) {
                    Ok(0) => break,
                    Ok(n) => count += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => panic!("{e}"),
                }
            }
            count
        });
        Self {
            stop,
            reader,
            filled,
        }
    }

    pub fn finish(self) {
        let _ = self.stop.send(());
        assert_eq!(
            self.reader.join().unwrap(),
            self.filled,
            "startup wrote to full stderr pipe"
        );
    }
}

pub fn delegated_stderr(mode: &str) -> (std::process::Stdio, Option<PipeRescue>) {
    let mut pipe = [-1; 2];
    // SAFETY: both slots receive fresh owned descriptors.
    unsafe {
        assert_eq!(
            libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK),
            0
        );
        let reader = std::fs::File::from_raw_fd(pipe[0]);
        let mut writer = std::fs::File::from_raw_fd(pipe[1]);
        if mode == "disconnected" {
            return (writer.into(), None);
        }
        // Fill down to the last byte, then optionally restore blocking writes.
        let mut filled = 0;
        for bytes in [&[0; 4096][..], &[0][..]] {
            loop {
                match writer.write(bytes) {
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("{e}"),
                }
            }
        }
        if mode == "full" {
            assert_eq!(libc::fcntl(pipe[1], libc::F_SETFL, 0), 0);
        }
        (writer.into(), Some(PipeRescue::new(reader, filled)))
    }
}
