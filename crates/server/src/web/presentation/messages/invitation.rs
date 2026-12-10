//! Plain text for the hosted invitation state machine. Role names, identifiers
//! and user input are supplied separately by the renderer.
use super::{same_placeholders, Locale};

macro_rules! invitation_catalog {
    ($($id:ident: $en:literal, $ja:literal;)*) => {
        #[derive(serde::Serialize)]
        pub(in crate::web) struct InvitationMessages {
            $(pub(in crate::web) $id: &'static str,)*
        }
        const EN: InvitationMessages = InvitationMessages { $($id: $en,)* };
        const JA: InvitationMessages = InvitationMessages { $($id: $ja,)* };
        const _: () = assert!(true $(&& same_placeholders($en, $ja))*);
    };
}

invitation_catalog! {
    unavailable_heading: "Invitation temporarily unavailable",
        "現在、招待を開けません";
    retry_from_email: "Reopen the link from your email to try again later.",
        "時間をおいて、招待メールのリンクをもう一度開いてください。";
    invalid_heading: "Unable to open this invitation",
        "招待を開けませんでした";
    invalid_help: "Open the original invitation from your email. Use the same browser profile for an address or challenge link. If the invitation remains unavailable, contact the inviter.",
        "招待メールのリンクをもう一度開いてください。メールアドレスの確認や本人確認のリンクは、手続きを始めたブラウザーの同じプロファイルで開いてください。それでも開けない場合は、招待した方にお問い合わせください。";
    mail_link_expired: "This email link has expired",
        "このメールのリンクは有効期限が切れています";
    expired_invitation_help: "Ask the inviter for a new invitation.",
        "招待した方に新しい招待を依頼してください。";
    expired_step_help: "Reopen the original invitation email in the browser where you started. If that invitation has expired, ask the inviter for a new one.",
        "手続きを始めたブラウザーで、元の招待メールを開き直してください。その招待も期限切れの場合は、招待した方に新しい招待を依頼してください。";
    step_error: "Unable to confirm this step",
        "この手順の結果を確認できませんでした";
    uncertain_acceptance: "Outcome unconfirmed. Check your membership using an independently authorized application before starting again.",
        "組織に参加できたか、まだ確認できません。やり直す前に、この招待とは別にアクセスを許可したアプリで、組織のメンバーになっているか確認してください。";
    check_without_sending: "You can check the current step without sending a new message.",
        "新しいメールを送らずに、現在の手順を確認できます。";
    check_step: "Check current step",
        "現在の手順を確認";
    reopen_original: "Reopen the original invitation email in the browser where you started.",
        "手続きを始めたブラウザーで、元の招待メールのリンクを開き直してください。";
    signed_in_account: "Signed-in account",
        "サインイン中のアカウント";
    current_account: "The account signed in to this browser",
        "このブラウザーでサインイン中のアカウント";
    technical_details: "Technical details",
        "技術情報";
    role_identifiers: "Role identifiers",
        "役割のID";
    subject: "Account subject",
        "アカウントの識別子";
    switch_notice: "This browser is signed in to another account. Continuing sign-in can switch accounts. To keep using the current account here, open the invitation in another browser.",
        "このブラウザーでは別のアカウントを使用中です。別のアカウントでサインインすると、このブラウザーで使うアカウントが切り替わります。今のアカウントを使い続けるには、別のブラウザーで招待を開いてください。";
    entry_heading: "Would you like to join this organization?", "この組織への参加手続きに進みますか？";
    continue_join: "Continue to join", "参加手続きに進む";
    not_now: "Not now", "今は参加しない";
    choose_account: "How would you like to continue?", "このサービスのアカウントをお持ちですか？";
    first_time: "Create an account", "初めての方";
    have_account: "I have an account", "アカウントをお持ちの方";
    invited_by: "Invited by", "招待した人";
    administrator_inviter: "Organization administrator", "組織の管理者";
    member_inviter: "Organization member", "組織のメンバー";
    back: "Back", "戻る";
    registration_email_help: "We will send a confirmation to the invited email address. After setting a password, use that address to sign in, including on another device.",
        "招待先のメールアドレスに確認メールを送ります。パスワードを設定すると、別の端末でもこのアドレスでサインインできます。";
    switch_account: "Switch account",
        "アカウントを切り替える";
    create_account: "Create an account",
        "アカウントを作成する";
    recover_password: "Recover your password",
        "パスワードを再設定する";
    use_different_id: "Use a different sign-in identifier",
        "別のメールアドレスまたはアカウントIDを使う";
    login_id_example: "For example, name@example.com or your account ID.",
        "例：name@example.com またはアカウントID";
    recovery_guidance: "If your account has a different verified email address, sign in as usual or use your account’s regular recovery process.",
        "アカウントに登録した確認済みのメールアドレスが招待先と異なる場合は、通常の方法でサインインするか、パスワードを再設定してください。";
    identity_budget: "For this invitation, you can request up to five emails in total to register or reset your password. Each link is valid for up to ten minutes. After saving your password, sign in to continue.",
        "登録とパスワード再設定のメールは、この招待で合わせて5回まで依頼できます。リンクの有効期限は最長10分です。パスワードを保存したら、サインインして手続きを続けてください。";
    send_registration: "Send registration email",
        "登録メールを送信";
    send_recovery: "Send recovery email",
        "パスワード再設定メールを送信";
    login_id: "Login identifier",
        "メールアドレスまたはアカウントID";
    set_password: "Set your password",
        "パスワードを設定";
    credentials_help: "Saving your credentials completes the address check. You will then sign in to continue.",
        "パスワードを保存すると、メールアドレスの確認が完了します。そのあとでサインインして、参加手続きを続けてください。";
    save_credentials: "Save credentials",
        "パスワードを保存";
    new_password: "New password",
        "新しいパスワード";
    confirm_password: "Confirm password",
        "新しいパスワードをもう一度入力";
    required_login_id: "Enter your sign-in identifier.",
        "メールアドレスまたはアカウントIDを入力してください。";
    invalid_login_id: "Use at most 255 bytes, without leading or trailing whitespace or control characters.",
        "255バイト以内で入力してください。前後に空白を入れず、制御文字は使わないでください。";
    required_password: "Enter a password.",
        "パスワードを入力してください。";
    password_size: "Use a password between {min} and {max} bytes.",
        "パスワードは{min}〜{max}バイトで入力してください。";
    password_mismatch: "The two passwords must match.",
        "2つのパスワードが一致していません。";
    confirm_membership: "Confirm organization membership",
        "組織への参加を確認";
    issuer: "Issuer",
        "認証の発行者";
    organization: "Organization",
        "組織";
    organization_id: "Organization ID",
        "組織ID";
    roles: "Offered roles",
        "参加後の役割";
    no_roles: "No additional roles.",
        "追加の役割はありません。";
    join_notice: "Joining creates membership for the account shown above.",
        "参加すると、上に表示されているアカウントが組織のメンバーになります。";
    join: "Accept and join organization",
        "招待を承諾して組織に参加";
    original_browser: "Open the verification link in the same browser profile you used to request the email. To use another device, open the original invitation on that device, sign in and request a new verification email.",
        "確認メールのリンクは、メールを依頼したときと同じブラウザープロファイルで開いてください。別の端末で続けるには、その端末で元の招待メールを開き、サインインして新しい確認メールを依頼してください。";
    registration_saved: "Account created and password saved",
        "アカウントを登録し、パスワードを保存しました";
    recovery_saved: "Password reset complete",
        "パスワードを再設定しました";
    password_saved: "Password saved",
        "パスワードを保存しました";
    saved_sign_in_help: "Sign in with the account whose password you just saved to continue this invitation. If you have returned here after signing in, sign in again with that account.",
        "この招待を続けるには、パスワードを保存したアカウントでサインインしてください。サインイン後にこの画面に戻った場合は、同じアカウントでもう一度サインインしてください。";
    sign_in_to_invitation: "Sign in to this invitation",
        "サインインして招待の手続きを続ける";
    leave_procedure: "Leave this invitation for now",
        "招待の手続きを中断";
    continue_invitation: "Continue your invitation",
        "招待の手続きを続ける";
    login_pending: "You have already started signing in. To register or recover your account instead, cancel this flow and reopen the original invitation email.",
        "サインインの途中です。アカウントの作成やパスワードの再設定に切り替えるには、この手続きを中断して元の招待メールを開き直してください。";
    continue_login: "Continue sign-in",
        "サインインを続ける";
    prove_address: "Sign in to prove control of the invited address and review the organization and roles before joining.",
        "サインインして、招待先のメールアドレスを確認してください。参加を決める前に、組織と役割を確認できます。";
    sign_in: "Sign in",
        "サインイン";
    login_unavailable: "Sign-in is temporarily unavailable",
        "一時的にサインインできません";
    login_unavailable_help: "The issuer could not complete sign-in. No verification email was sent. Sign in again to continue.",
        "サインインを完了できませんでした。確認メールは送信されていません。もう一度サインインしてください。";
    sign_in_again: "Sign in again",
        "もう一度サインイン";
    continue_as_account: "Continue as this account",
        "このアカウントで手続きを続ける";
    review_offer: "Review participation", "参加内容を確認する";
    check_mail: "Check your email",
        "メールを確認";
    open_identity_mail: "Open the registration or recovery message in the same browser profile.",
        "登録またはパスワード再設定のメールにあるリンクを、手続きを始めたブラウザーの同じプロファイルで開いてください。";
    send_verification_heading: "Send a verification email",
        "確認メールを送信";
    send_verification: "Send verification email",
        "確認メールを送信";
    no_send_slots: "If you already have a verification email with a valid link, open it in the browser where you requested it. Otherwise, ask the person who invited you for a new invitation.",
        "有効なリンクが届いていれば、確認メールを依頼したブラウザーで開いてください。有効なリンクが見つからない場合は、招待した方に新しい招待を依頼してください。";
    pending_send: "Check the pending send",
        "送信状況を確認";
    pending_send_help: "The first request may already have queued the message. Retry that same request to check.",
        "最初の操作でメールが送信待ちになっている可能性があります。同じ送信をもう一度試して、状況を確認してください。";
    retry_send: "Retry the same send",
        "同じメールの送信をもう一度試す";
    open_verification: "Open the verification email",
        "確認メールを開く";
    review_replacement: "Review a replacement request",
        "確認メールの再発行内容を確認";
    review_invitation: "Review the invitation",
        "招待を確認";
    show_details: "Show invitation details",
        "招待の詳細を表示";
    check_acceptance: "Check acceptance",
        "参加できたか確認";
    response_lost: "A response was lost. Retry the same confirmation while your original proofs are live.",
        "参加できたか確認できませんでした。本人確認の有効期限内に、同じ参加手続きをもう一度試してください。";
    retry_accept: "Retry the same acceptance",
        "同じ参加手続きをもう一度試す";
    details_unavailable: "Invitation details are unavailable",
        "招待の詳細を表示できません";
    contact_operator: "Invitation details are unavailable. Contact the domain operator, then try again before the displayed deadline.",
        "招待の詳細を表示できません。ドメインの運用者に問い合わせ、表示された期限までにもう一度お試しください。";
    exhausted: "You have used all five verification email requests",
        "確認メールの依頼が5回に達しました";
    exhausted_help: "If a verification link is still valid, open it in the browser where you requested it to continue. If it has expired, contact the inviter for a new invitation.",
        "有効なリンクが残っていれば、メールを依頼したブラウザーで開いて手続きを続けてください。期限が切れていたら、招待した方に新しい招待を依頼してください。";
    expired: "The verification link has expired",
        "確認メールのリンクは期限切れです";
    expired_help: "Check how many requests you have left before asking for another verification email.",
        "次の確認メールを依頼する前に、残り回数を確認してください。";
    remaining: "Check remaining requests",
        "メールをあと何回送れるか確認";
    restart_heading: "Restart this invitation",
        "招待を最初からやり直す";
    restart_help: "If you start again, the previous verification link will stop working. The number of emails you can still request stays the same.",
        "やり直すと、前の確認メールのリンクは使えなくなります。確認メールを依頼できる残り回数は変わりません。";
    restart: "Restart invitation",
        "招待をやり直す";
    accepted: "Invitation accepted",
        "招待を承諾しました";
    accepted_help: "Your membership was recorded. Sign in to the application again to use it.",
        "組織のメンバーになりました。利用するには、アプリにもう一度サインインしてください。";
    return_to_app: "Return to application",
        "アプリに戻る";
    unconfirmed: "Outcome unconfirmed",
        "結果を確認できません";
    unconfirmed_help: "Check your membership using an independently authorized application.",
        "この招待とは別にアクセスを許可したアプリで、組織のメンバーになっているか確認してください。";
    closed: "Invitation flow closed",
        "招待の手続きは終了しました";
    closed_help: "If you still need to join, reopen the original invitation email. If the invitation has expired, ask the person who invited you for a new one.",
        "参加手続きが済んでいない場合は、元の招待メールを開き直してください。招待の期限が切れていたら、招待した方に新しい招待を依頼してください。";
    budget: "You have {remaining} of 5 verification email requests left for this invitation across all your devices.",
        "この招待で確認メールを依頼できるのは、すべての端末を合わせて5回までです。残り{remaining}回です。";
    send_deadline: "Sending uses one request. The link expires no later than {deadline}. A delivery retry can take at least 60 seconds.",
        "送信すると残り回数が1回減ります。{deadline}を過ぎるとリンクは使えません。自動再送には60秒以上かかることがあります。";
    complete_before: "Complete the address check before {deadline}.",
        "{deadline}までにアドレスの確認を完了してください。";
    deadline: "Deadline: {deadline}",
        "期限は{deadline}です。";
}

impl Locale {
    pub(in crate::web) fn invitation_account_label<'a>(
        self,
        identifier: &'a str,
        subject: &str,
    ) -> &'a str {
        // Older hosted grants store the subject as the identifier when no account label exists.
        if identifier.trim().is_empty() || identifier == subject {
            self.invitation_messages().current_account
        } else {
            identifier
        }
    }

    pub(in crate::web) const fn invitation_messages(self) -> &'static InvitationMessages {
        match self {
            Self::En => &EN,
            Self::Ja => &JA,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Locale;

    #[test]
    fn missing_or_legacy_account_labels_use_the_selected_language() {
        for locale in Locale::SUPPORTED {
            let fallback = locale.invitation_messages().current_account;
            assert_eq!(
                locale.invitation_account_label("regular name", "subject"),
                "regular name"
            );
            assert_eq!(
                locale.invitation_account_label("subject", "subject"),
                fallback
            );
            assert_eq!(locale.invitation_account_label(" ", "subject"), fallback);
        }
    }
}
