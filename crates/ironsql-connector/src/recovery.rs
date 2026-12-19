//! Session state tracking for connection resiliency ([MS-TDS] 2.2.6.4, SESSIONRECOVERY).

use std::collections::BTreeMap;

use ironsql_pdu::login7::feature_id;
use ironsql_pdu::session_recovery::{SessionRecoveryData, SessionRecoveryFeature};
use ironsql_pdu::token::{EnvChange, SessionStateEntry, Token, decode_state_set};
use ironsql_pdu::types::Collation;
use ironsql_pdu::{EncodeResult, ReadCursor, WriteBuf};

use crate::ConnectionResult;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Environment {
    database: Option<String>,
    collation: Option<Collation>,
    language: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    value: Vec<u8>,
    recoverable: bool,
}

/// What a client keeps to recover its session on a new connection: the session after login, and its changes
/// since (ENVCHANGE for the database, collation and language; SESSIONSTATE for the rest).
#[derive(Debug, Clone)]
pub struct SessionRecovery {
    initial: Environment,
    initial_states: BTreeMap<u8, Vec<u8>>,
    current: Environment,
    states: BTreeMap<u8, State>,
    /// The sequence number reached its maximum: recovery is off for good on this connection.
    exhausted: bool,
}

impl SessionRecovery {
    /// Starts tracking after a login, if the server acknowledged session recovery.
    pub fn from_login(info: &ConnectionResult) -> Option<Self> {
        let ack = info.feature(feature_id::SESSION_RECOVERY)?;
        // A malformed initial state makes the session unrecoverable rather than failing the connection.
        let initial_states = decode_state_set(&mut ReadCursor::new(ack)).ok()?;
        let initial = Environment {
            database: info.database.clone(),
            collation: info.collation,
            language: info.language.clone(),
        };
        let mut recovery = Self {
            current: initial.clone(),
            initial,
            states: initial_states
                .iter()
                .map(|entry| {
                    (
                        entry.id,
                        State {
                            value: entry.value.clone(),
                            recoverable: true,
                        },
                    )
                })
                .collect(),
            initial_states: initial_states
                .into_iter()
                .map(|entry| (entry.id, entry.value))
                .collect(),
            exhausted: false,
        };
        if let Some(state) = &info.session_state {
            recovery.on_token(&Token::SessionState(state.clone()));
        }
        Some(recovery)
    }

    /// Follows a token of a response.
    pub fn on_token(&mut self, token: &Token) {
        match token {
            Token::EnvChange(EnvChange::Database { new, .. }) => self.current.database = Some(new.clone()),
            Token::EnvChange(EnvChange::Language { new, .. }) => self.current.language = Some(new.clone()),
            Token::EnvChange(EnvChange::SqlCollation { new, .. }) => self.current.collation = *new,
            // Both sides go back to the state after login ([MS-TDS] 2.2.6.4).
            Token::EnvChange(EnvChange::ResetConnectionAck) => self.reset(),
            Token::SessionState(state) => {
                if state.sequence == u32::MAX {
                    self.exhausted = true;
                }
                for entry in &state.entries {
                    self.states.insert(
                        entry.id,
                        State {
                            value: entry.value.clone(),
                            recoverable: state.recoverable,
                        },
                    );
                }
            }
            _ => {}
        }
    }

    /// Returns to the session state after login, as a connection reset does.
    pub fn reset(&mut self) {
        if self.exhausted {
            return;
        }
        self.current = self.initial.clone();
        self.states = self
            .initial_states
            .iter()
            .map(|(id, value)| {
                (
                    *id,
                    State {
                        value: value.clone(),
                        recoverable: true,
                    },
                )
            })
            .collect();
    }

    /// `true` when the server marked every session state recoverable.
    pub fn is_recoverable(&self) -> bool {
        !self.exhausted && self.states.values().all(|state| state.recoverable)
    }

    /// The current database.
    pub fn database(&self) -> Option<&str> {
        self.current.database.as_deref()
    }

    /// The SESSIONRECOVERY feature data of a recovery login: the initial session, then what changed.
    pub fn feature_data(&self) -> EncodeResult<Vec<u8>> {
        let entries = |states: &mut dyn Iterator<Item = (u8, &Vec<u8>)>| {
            states
                .filter(|(_, value)| !value.is_empty())
                .map(|(id, value)| SessionStateEntry {
                    id,
                    value: value.clone(),
                })
                .collect::<Vec<_>>()
        };
        let changed = |initial: &Option<String>, current: &Option<String>| {
            current.as_ref().filter(|_| current != initial).cloned()
        };
        let feature = SessionRecoveryFeature {
            initial: SessionRecoveryData {
                database: self.initial.database.clone(),
                collation: self.initial.collation,
                language: self.initial.language.clone(),
                states: entries(&mut self.initial_states.iter().map(|(id, value)| (*id, value))),
            },
            to_be: SessionRecoveryData {
                database: changed(&self.initial.database, &self.current.database),
                collation: self
                    .current
                    .collation
                    .filter(|_| self.current.collation != self.initial.collation),
                language: changed(&self.initial.language, &self.current.language),
                states: entries(
                    &mut self
                        .states
                        .iter()
                        .filter(|(id, state)| self.initial_states.get(id) != Some(&state.value))
                        .map(|(id, state)| (*id, &state.value)),
                ),
            },
        };
        let mut buf = WriteBuf::new();
        feature.encode(&mut buf)?;
        Ok(buf.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use ironsql_pdu::TdsVersion;
    use ironsql_pdu::prelogin::PreloginVersion;
    use ironsql_pdu::token::{FeatureAck, LoginAck, SessionState};

    use super::*;
    use crate::NegotiatedEncryption;

    fn login(ack: Vec<u8>) -> ConnectionResult {
        ConnectionResult {
            login_ack: LoginAck {
                interface: 1,
                tds_version: TdsVersion::V7_4,
                prog_name: String::from("Microsoft SQL Server"),
                major: 16,
                minor: 0,
                build: 0,
            },
            server_version: PreloginVersion::default(),
            encryption: NegotiatedEncryption::None,
            packet_size: 4096,
            database: Some(String::from("master")),
            language: Some(String::from("us_english")),
            collation: Some(Collation::default()),
            features: vec![FeatureAck {
                id: feature_id::SESSION_RECOVERY,
                data: ack,
            }],
            messages: Vec::new(),
            routing: None,
            session_state: None,
            mars: false,
        }
    }

    fn state(sequence: u32, recoverable: bool, id: u8, value: &[u8]) -> Token {
        Token::SessionState(SessionState {
            sequence,
            recoverable,
            entries: vec![SessionStateEntry {
                id,
                value: value.to_vec(),
            }],
        })
    }

    #[test]
    fn tracks_changes_and_resets() {
        // Initial states 1 = [10], 2 = [20].
        let mut recovery = SessionRecovery::from_login(&login(vec![1, 1, 10, 2, 1, 20])).unwrap();
        assert!(
            SessionRecovery::from_login(&ConnectionResult {
                features: Vec::new(),
                ..login(Vec::new())
            })
            .is_none()
        );

        let unchanged =
            SessionRecoveryFeature::decode(&mut ReadCursor::new(&recovery.feature_data().unwrap())).unwrap();
        assert_eq!(unchanged.initial.database.as_deref(), Some("master"));
        assert_eq!(unchanged.initial.states.len(), 2);
        assert_eq!(unchanged.to_be, SessionRecoveryData::default());

        recovery.on_token(&Token::EnvChange(EnvChange::Database {
            new: String::from("inventory"),
            old: String::from("master"),
        }));
        recovery.on_token(&state(0, true, 2, &[21]));
        recovery.on_token(&state(1, true, 3, &[30]));
        let data = SessionRecoveryFeature::decode(&mut ReadCursor::new(&recovery.feature_data().unwrap())).unwrap();
        assert_eq!(data.to_be.database.as_deref(), Some("inventory"));
        assert_eq!(data.to_be.language, None);
        assert_eq!(
            data.to_be.states,
            [
                SessionStateEntry { id: 2, value: vec![21] },
                SessionStateEntry { id: 3, value: vec![30] }
            ]
        );
        assert!(recovery.is_recoverable());

        recovery.on_token(&state(2, false, 3, &[31]));
        assert!(!recovery.is_recoverable());
        recovery.on_token(&state(3, true, 3, &[32]));
        assert!(recovery.is_recoverable());

        recovery.on_token(&Token::EnvChange(EnvChange::ResetConnectionAck));
        assert_eq!(recovery.database(), Some("master"));
        let reset = SessionRecoveryFeature::decode(&mut ReadCursor::new(&recovery.feature_data().unwrap())).unwrap();
        assert_eq!(reset.to_be, SessionRecoveryData::default());

        recovery.on_token(&state(u32::MAX, true, 1, &[11]));
        assert!(!recovery.is_recoverable());
    }
}
