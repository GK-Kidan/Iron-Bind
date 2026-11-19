pub mod forward;
pub mod recursive;

use crate::dns::message::Message;
use crate::dns::question::Question;
use crate::error::ServerError;

pub trait Resolver: Send + Sync {
    fn resolve(&self, q: &Question) -> Result<Message, ServerError>;
}
