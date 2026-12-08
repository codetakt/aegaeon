use crate::organizations::authentication::UpstreamOwner;

impl UpstreamOwner {
    pub(in crate::web) fn matches_session(
        &self,
        origin: Option<super::AuthenticationOrigin>,
        subject: &str,
    ) -> bool {
        self.subject == subject
            && self.identity_revision > 0
            && self.account_link_revision > 0
            && !self.user_id.is_nil()
            && !self.account_link_id.is_nil()
            && origin
                == Some(super::AuthenticationOrigin::Upstream {
                    connection_id: self.context.connection_id,
                })
    }
}
