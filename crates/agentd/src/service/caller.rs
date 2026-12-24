//! Who a request comes from (R-036 design §三).
//!
//! The admin socket may name any owner, as before. An owner's own socket speaks for that owner
//! alone: what the request says about its owner is only compared with it. Every handler does
//! that first, on the request itself, so that digests, locks and records never see another
//! owner's name.

use super::*;

/// The socket a request came in through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// The 0600 admin socket: the request names the owner.
    Admin,
    /// The socket of this owner.
    Bound(Arc<str>),
}

impl AgentdService {
    /// The service as `owner`'s socket serves it.
    #[must_use]
    pub fn bound_to(&self, owner: &str) -> Self {
        Self {
            caller: Caller::Bound(owner.into()),
            slot: None,
            ..self.clone()
        }
    }

    /// The owner this request is limited to.
    pub(super) fn bound(&self) -> Option<&str> {
        match &self.caller {
            Caller::Admin => None,
            Caller::Bound(owner) => Some(owner),
        }
    }

    /// Fill in the caller's owner; refuse any other.
    pub(super) fn own(&self, owner: &mut String) -> Result<(), Status> {
        match self.bound() {
            Some(me) if owner.is_empty() => me.clone_into(owner),
            Some(me) if owner != me => {
                return Err(simple_status(
                    Code::PermissionDenied,
                    ErrorCode::OwnerMismatch,
                    format!("this socket belongs to owner {me:?}; the request names {owner:?}"),
                    "",
                ));
            }
            _ => {}
        }
        Ok(())
    }

    /// [`Self::own`] for the key's owner. The request id is checked here too, because some of the
    /// tables in memory it goes into come before the check of `aos-meta`, or without one.
    pub(super) fn own_key(&self, key: &mut Option<proto::IdempotencyKey>) -> Result<(), Status> {
        let Some(k) = key else { return Ok(()) };
        self.own(&mut k.owner)?;
        if self.bound().is_some() && !k.request_id.is_empty() {
            aos_meta::model::validate_name("request id", &k.request_id).map_err(map_meta_error)?;
        }
        Ok(())
    }

    /// [`Self::own`] for the pin's owner.
    pub(super) fn own_pin(&self, pin: &mut Option<proto::PinSpec>) -> Result<(), Status> {
        pin.as_mut().map_or(Ok(()), |p| self.own(&mut p.owner))
    }

    /// Whether the caller may learn that something of `owner` exists. `None` is a frame whose
    /// owner is not known: only the admin socket sees those.
    pub(super) fn sees(&self, owner: Option<&str>) -> bool {
        self.bound().is_none_or(|me| owner == Some(me))
    }
}
