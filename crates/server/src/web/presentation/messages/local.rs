//! Public-facing outcomes for hosted password forms and result pages.
use super::Messages;

macro_rules! local_messages {
    ($($variant:ident => $field:ident),+ $(,)?) => {
        #[derive(Clone, Copy)]
        pub(crate) enum LocalMessage {
            $($variant,)+
        }

        impl LocalMessage {
            pub(crate) fn text(self, catalog: &Messages) -> &'static str {
                match self { $(Self::$variant => catalog.$field,)+ }
            }

            pub(crate) fn id(self) -> &'static str {
                match self { $(Self::$variant => stringify!($field),)+ }
            }
        }
    };
}

local_messages! {
    ActivateAccount => activate_account,
    ResetPassword => reset_password,
    ContactTitle => contact_title,
    ContactInvalid => contact_invalid,
    ContactUnavailable => contact_unavailable,
    ContactLimit => contact_limit,
    ContactSignIn => contact_sign_in,
    ContactExpiredSignIn => contact_expired_sign_in,
    ContactThrottled => contact_throttled,
    ContactAvailable => contact_available,
    ContactIncorrectPassword => contact_incorrect_password,
    ContactVerified => contact_verified,
    ContactCompleted => contact_completed,
    ContactPending => contact_pending,
    ContactFormCapacity => contact_form_capacity,
    InvalidRequest => local_invalid_request,
    InvalidReturn => local_invalid_return,
    UnsupportedContext => local_unsupported_context,
    LocalContextUnavailable => local_local_context_unavailable,
    Unavailable => local_unavailable,
    LocalDisabled => local_local_disabled,
    TemporarilyUnavailable => local_temporarily_unavailable,
    LocalUnavailable => local_local_unavailable,
    ServerError => local_server_error,
    AuditFailed => local_audit_failed,
    SignedIn => local_signed_in,
    SignInSucceeded => local_sign_in_succeeded,
    LoginRequestFailed => local_login_request_failed,
    SignInFailed => local_sign_in_failed,
    TooManyAttempts => local_too_many_attempts,
    LoginUnavailable => local_login_unavailable,
    InvalidForm => local_invalid_form,
    InvalidFormToken => local_invalid_form_token,
    IdentifierRequired => local_identifier_required,
    PasswordRequired => local_password_required,
    RestartSignIn => local_restart_sign_in,
    InvalidSignInRequest => local_invalid_sign_in_request,
    RestartForForm => local_restart_for_form,
    InvalidSignInSubmission => local_invalid_sign_in_submission,
    SignInAgain => local_sign_in_again,
    SignInTooEarly => local_sign_in_too_early,
    SignInAfterReset => local_sign_in_after_reset,
    TokenRedeemed => local_token_redeemed,
    TokenUnavailable => local_token_unavailable,
    RedemptionFailed => local_redemption_failed,
    TokenRequired => local_token_required,
    ConfirmationRequired => local_confirmation_required,
    PasswordsDiffer => local_passwords_differ,
    ShortPassword => local_short_password,
    LongPassword => local_long_password,
    PasswordProcessingFailed => local_password_processing_failed,
    TryAgain => local_try_again,
    TotpInvalidCode => totp_invalid_code,
    TotpExpired => totp_expired,
    TotpEnrolled => totp_enrolled,
    TotpRotated => totp_rotated,
    TotpRevoked => totp_revoked,
    TotpWaitForNext => totp_wait_for_next,
    TotpRefused => totp_refused,
    TotpRetirementDenied => totp_retirement_denied,
    TotpRecoveryRequired => totp_recovery_required,
    TotpUnavailable => totp_unavailable,
}
