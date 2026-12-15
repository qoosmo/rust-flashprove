//! Standalone CPU BAT at the first IOPP stage.

use flashprove_iop::bat;
use flashprove_iop::psc_session::PscSession;
use flashprove_iop::relation::{GroupId, GroupLayout, GroupRow};
use flashprove_transcript::{Chain, RoundKind, TranscriptError};

#[derive(Debug)]
pub enum BatError {
    Statement(&'static str),
    RowCount { expected: usize, actual: usize },
    Transcript(TranscriptError),
}

impl std::fmt::Display for BatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Statement(error) => f.write_str(error),
            Self::RowCount { expected, actual } => {
                write!(f, "BAT: planned {expected} claims, got {actual}")
            }
            Self::Transcript(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for BatError {}

/// Close the first BAT's empty algebraic message and bind the group.
/// The supplied row count comes from the public plan. On failure the group
/// and chain remain available for retry.
pub fn start_bat(
    session: &mut PscSession,
    group: GroupId,
    expected_rows: usize,
    chain: &mut Chain,
) -> Result<(GroupLayout, GroupRow), BatError> {
    let mut next = chain.clone();
    let batch = session.edit_statement(|statement| {
        let run = statement.begin_run(group).map_err(BatError::Statement)?;
        if run.rows.len() != expected_rows {
            return Err(BatError::RowCount {
                expected: expected_rows,
                actual: run.rows.len(),
            });
        }
        let challenge = next
            .close_round(&[], RoundKind::Algebraic, 0, 0)
            .and_then(|mut draw| draw.extension())
            .map_err(BatError::Transcript)?;
        let layout = run.layout.clone();
        Ok((layout, bat::combine(statement, group, run, challenge)))
    })?;
    *chain = next;
    Ok(batch)
}
