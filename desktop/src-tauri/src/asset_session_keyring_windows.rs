//! Windows DPAPI keyring driver plugged into the existing OriginalWork/ChildBook.
//! The blocking worker never acquires owner.child: child() owns that mutex through real join.
#![forbid(unsafe_code)]
use super::*;
use crate::vault_keyring_windows::{LookupInput, Problem};

fn gate(state: &DocumentState, owner: &Arc<OriginalWork>) -> Result<Instant, Problem> {
    let slot = state.slot.as_ref().filter(|s| {
        Arc::ptr_eq(&s.owner, owner)
            && matches!(s.operation, Operation::Initialize | Operation::Unlock | Operation::Prepare)
    }).ok_or(Problem::Interrupted)?;
    if !state.lifetime.original_bound()
        || state.lost_observed
        || state.exhausted
        || state.unknown
        || state.stopping
        || state.quit_pending
        || state.retiring
        || state.lock_pending
        || owner.interrupted()
        || slot.phase != Phase::Assessing
        || slot.cleanup_end.is_some()
    {
        return Err(Problem::Interrupted);
    }
    owner.endpoint().filter(|end| Instant::now() < *end).ok_or(Problem::Interrupted)
}

impl DocumentBinding {
    fn windows_keyring_report(&self, owner: &Arc<OriginalWork>) -> Result<(), Problem> {
        let mut state = self.lock();
        self.expire(&mut state, Instant::now());
        let mut book = owner.keyring.try_lock().map_err(|_| Problem::CleanupUnknown)?;
        if owner.interrupted() {
            book.interrupt();
        }
        if keyring_problem_stop(&mut state, owner, book.problem().zip(book.problem_at())) {
            self.bump(&mut state);
        }
        keyring_constrain_cleanup(&state, owner, &mut book);
        let unknown = book.document_cleanup_unknown();
        drop(book);
        if unknown {
            self.coordinator_failed(&mut state, UnknownOrigin::NotRecorded, Some(owner));
        }
        Ok(())
    }

    #[cfg(feature = "desktop-shell")]
    pub(super) async fn drive_keyring_lookup(
        &self,
        owner: &Arc<OriginalWork>,
        input: LookupInput,
    ) -> Result<(), Problem> {
        {
            let mut state = self.lock();
            self.expire(&mut state, Instant::now());
            let end = gate(&state, owner)?;
            lookup_memory::enter(&state, owner, input, end)?;
        }
        let actual = child(owner, ChildJob::KeyringHelper(self.clone())).await;
        // No candidate exists before the actual existing blocking-child join.
        {
            let mut state = self.lock();
            self.expire(&mut state, Instant::now());
            let eligible = gate(&state, owner).is_ok();
            let joined = owner.child.try_lock().map_err(|_| Problem::CleanupUnknown)?;
            if joined.handle.is_some()
                || !matches!(joined.receipt, JoinReceipt::New | JoinReceipt::Returned)
            {
                return Err(Problem::CleanupUnknown);
            }
            let mut book = owner.keyring.try_lock().map_err(|_| Problem::CleanupUnknown)?;
            keyring_constrain_cleanup(&state, owner, &mut book);
            if !eligible || owner.interrupted() {
                book.interrupt();
            }
            match actual {
                Ok(ChildEnd::KeyringHelper(result)) => book.child_joined(result),
                Ok(ChildEnd::Refused(_)) | Err(_) => book.child_not_started(),
                _ => book.fail(Problem::CleanupUnknown),
            }
        }
        self.windows_keyring_report(owner)?;
        let book = owner.keyring.try_lock().map_err(|_| Problem::CleanupUnknown)?;
        if !book.resources_settled() {
            return Err(Problem::CleanupUnknown);
        }
        book.problem().map_or(Ok(()), Err)
    }
}

pub(super) fn execute(document: &DocumentBinding, owner: &Arc<OriginalWork>) -> Result<(), Problem> {
    let result = {
        let mut book = owner.keyring.lock().map_err(|_| Problem::CleanupUnknown)?;
        book.enter_driver()?;
        if owner.interrupted() {
            book.interrupt();
            Err(Problem::Interrupted)
        } else {
            book.execute_dpapi(&mut || owner.interrupted())
        }
    };
    if document.windows_keyring_report(owner).is_err() {
        owner
            .keyring
            .lock()
            .map_err(|_| Problem::CleanupUnknown)?
            .fail(Problem::CleanupUnknown);
    }
    result
}
