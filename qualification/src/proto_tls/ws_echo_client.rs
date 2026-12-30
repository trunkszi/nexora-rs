//! Drives every case of an Autobahn fuzzing server with the WebSocket client of the library.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

use nexora::{
    ClientContext, Headers, Proactor, WebSocketClient, WebSocketSession, WebSocketSessionId,
    websocket_client::{WebSocketClientConfig, WebSocketEvent},
};

use super::{
    records::{Outcome, failed},
    ws_echo_server::MAX_MESSAGE,
};

const CASE_TIMEOUT: Duration = Duration::from_secs(120);

pub struct FuzzingServer {
    port: u16,
    agent: String,
    proactor: Proactor,
    client: WebSocketClient,
}

impl FuzzingServer {
    pub fn new(port: u16, agent: &str) -> Outcome<Self> {
        let mut proactor = Proactor::builder().build().map_err(nexora::Error::from)?;
        let config = WebSocketClientConfig {
            max_frame_size: MAX_MESSAGE,
            max_message_size: MAX_MESSAGE,
            // Every address is a literal, so no query ever leaves the host.
            dns_servers_csv: Some("127.0.0.1".into()),
            ..WebSocketClientConfig::default()
        };
        let client = WebSocketClient::new(&mut proactor, config)?;
        Ok(Self {
            port,
            agent: agent.to_owned(),
            proactor,
            client,
        })
    }

    /// Opens one session and drives it until the client has released it. An upgrade that fails is
    /// an error, but the fuzzing server judges how an open session ends.
    fn visit<F>(&mut self, target: &str, on_event: F) -> Outcome<()>
    where
        F: FnMut(&mut ClientContext, &mut WebSocketSession, WebSocketEvent) + 'static,
    {
        let url = format!("ws://127.0.0.1:{}{target}", self.port);
        let opened = Rc::new(RefCell::new(None));
        let result = Rc::clone(&opened);
        let on_open = move |_: &mut ClientContext, _: WebSocketSessionId, outcome| {
            *result.borrow_mut() = Some(outcome);
        };
        let session = self
            .client
            .connect(&mut self.proactor, &url, Headers::new(), on_open)?;
        self.client.set_message_handler(session, on_event)?;
        let deadline = Instant::now() + CASE_TIMEOUT;
        while self.client.active_session_count() != 0 {
            if self.client.drive(&mut self.proactor)? == 0 {
                self.proactor
                    .wait_completions(1, Some(Duration::from_millis(20)), &mut self.client)
                    .map_err(nexora::Error::from)?;
            }
            if Instant::now() > deadline {
                return Err(failed(format!("{target} did not end")));
            }
        }
        match opened.take() {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) => Err(error.into()),
            None => Err(failed(format!("{target} ended without a result"))),
        }
    }

    fn case_count(&mut self) -> Outcome<u32> {
        let count = Rc::new(Cell::new(None));
        let slot = Rc::clone(&count);
        self.visit("/getCaseCount", move |_, _, event| {
            if let WebSocketEvent::Text(text) = event {
                slot.set(text.parse().ok());
            }
        })?;
        count
            .get()
            .filter(|&count| count != 0)
            .ok_or_else(|| failed("the fuzzing server announced no cases"))
    }

    /// Echoes the messages of every case, asks for the report, and returns the number of cases.
    pub fn run_cases(&mut self) -> Outcome<u32> {
        let count = self.case_count()?;
        let agent = self.agent.clone();
        for case in 1..=count {
            let target = format!("/runCase?case={case}&agent={agent}");
            self.visit(&target, |context, session, event| match event {
                WebSocketEvent::Text(text) => session.send_text(context, text),
                WebSocketEvent::Binary(data) => session.send_binary(context, data),
                WebSocketEvent::Ping(_) | WebSocketEvent::Pong(_) | WebSocketEvent::Close(_) => {}
            })?;
        }
        self.visit(&format!("/updateReports?agent={agent}"), |_, _, _| {})?;
        Ok(count)
    }
}
