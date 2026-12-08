function element(tag, text, parent = view) {
    const node = document.createElement(tag);
    if (text != null) node.textContent = text;
    parent.append(node);
    return node;
}
function heading(text) { element("h2", text); }
function paragraph(text) { element("p", text); }
function button(text, handler, secondary = false, parent = view) {
    const control = element("button", text, parent);
    control.type = "button";
    if (secondary) control.className = "secondary";
    control.addEventListener("click", handler);
    return control;
}
function post(label, action, input = {}, secondary = false, parent = view) {
    const control = button(label, () => { void submit(action, input); }, secondary, parent);
    control.dataset.action = action;
    if (input.purpose) control.dataset.purpose = input.purpose;
}
function requiredText(value) {
    if (typeof value !== "string" || value.trim() === "") throw new Error();
    return value;
}
function detail(list, term, value) {
    element("dt", term, list);
    element("dd", requiredText(value), list);
}
function account(state) {
    const list = element("dl");
    const {identifier, subject} = state.account;
    // A page may resume a flow on a replica still returning the older account label.
    detail(list, messages.signed_in_account, identifier === subject ? messages.current_account : identifier);
}
function loginNotice(state) {
    if (state.sessionAccount === "different") paragraph(messages.switch_notice);
}
function newAccount() {
    post(messages.switch_account, "switch", {}, true);
}
function deadline(seconds) {
    if (!Number.isSafeInteger(seconds) || seconds < 1) throw new Error();
    return new Date(seconds * 1000).toLocaleString(document.documentElement.lang, {
        dateStyle: "medium", timeStyle: "long"
    });
}
function budget(slots) {
    if (!Number.isInteger(slots) || slots < 0 || slots > 5) throw new Error();
    paragraph(messages.budget.replace("{remaining}", () => String(slots)));
}
function field(form, text, type, name, limits) {
    const label = element("label", text, form);
    const input = element("input", null, label);
    Object.assign(input, {type, name, required: true}, limits);
    input.addEventListener("input", () => input.setCustomValidity(""));
    return input;
}
function form(text, action, collect, parent = view) {
    const block = element("form", null, parent);
    block.className = "local-login";
    block.method = "post";
    block.noValidate = true;
    const values = collect(block);
    const control = element("button", text, block);
    control.type = "submit";
    if (action === "identityRequest") control.className = "secondary";
    control.dataset.action = action;
    block.addEventListener("submit", event => {
        event.preventDefault();
        if (!sending) values();
    });
}
function accountRoute(label, route, show) {
    const control = button(label, () => {
        view.replaceChildren();
        show();
        const title = view.querySelector("h2");
        if (title) { title.tabIndex = -1; title.focus(); }
    });
    control.dataset.route = route;
}
function signInOptions(state) {
    heading(messages.have_account);
    loginNotice(state);
    post(messages.sign_in, "login");
    recoveryOptions(state);
    accountRoute(messages.back, "back", () => {
        if (state.canRegister && state.sessionAccount !== "matching") accountChoices(state);
        else invitationEntry(state);
    });
}
function accountChoices(state) {
    heading(messages.choose_account);
    if (state.canRegister && state.sessionAccount !== "matching") {
        accountRoute(messages.first_time, "register", () => {
            heading(messages.create_account);
            paragraph(messages.registration_email_help);
            paragraph(messages.identity_budget);
            post(messages.send_registration, "identityRequest", {purpose: "registration"});
            accountRoute(messages.back, "back", () => accountChoices(state));
        });
    }
    accountRoute(messages.have_account, "signin", () => signInOptions(state));
    post(messages.not_now, "cancel", {}, true);
}
function invitationEntry(state) {
    if (state.offer === null) {
        heading(messages.details_unavailable);
        paragraph(messages.contact_operator);
        button(messages.check_step, () => location.reload());
        post(messages.not_now, "cancel", {}, true);
        return;
    }
    heading(messages.entry_heading);
    if (state.offer) {
        const list = element("dl");
        detail(list, messages.organization, state.offer.organizationName);
        detail(list, messages.roles, state.offer.roleLabels.length ? state.offer.roleLabels.join(", ") : messages.no_roles);
        detail(list, messages.invited_by, state.offer.inviterName ||
            (state.offer.delegated ? messages.member_inviter : messages.administrator_inviter));
    }
    loginNotice(state);
    accountRoute(messages.continue_join, "join", () => {
        if (state.sessionAccount === "matching" || !state.canRegister) signInOptions(state);
        else accountChoices(state);
    });
    post(messages.not_now, "cancel", {}, true);
}
function recoveryOptions(state) {
    if (!state.canRecover) return;
    const recovery = disclosure("recovery", messages.recover_password, view);
    element("p", messages.identity_budget, recovery);
    element("p", messages.recovery_guidance, recovery);
    let manual = recovery;
    if (state.canRecoverToInvitationAddress) {
        post(messages.send_recovery, "identityRequest", {purpose: "password_recovery"}, true, recovery);
        manual = disclosure("alternate-login", messages.use_different_id, recovery);
    }
    form(messages.send_recovery, "identityRequest", block => {
        const login = field(block, messages.login_id, "text", "loginIdentifier", {autocomplete: "username"});
        const hint = element("p", messages.login_id_example, block);
        hint.id = "login-id-example";
        login.setAttribute("aria-describedby", hint.id);
        return () => {
            const value = login.value;
            let error = "";
            if (!value) error = messages.required_login_id;
            else if (value.length > 255 || utf8.encode(value).length > 255 ||
                /^\p{White_Space}|\p{White_Space}$|\p{Cc}/u.test(value)) error = messages.invalid_login_id;
            login.setCustomValidity(error);
            if (block.reportValidity()) void submit("identityRequest", {purpose: "password_recovery", loginIdentifier: value});
        };
    }, manual);
}
function disclosure(id, label, parent) {
    const section = element("details", null, parent);
    section.id = id;
    element("summary", label, section);
    return section;
}
const utf8 = new TextEncoder();
function passwordError(value) {
    if (!value) return messages.required_password;
    const size = value.length > passwordMaxBytes ? value.length : utf8.encode(value).length;
    if (size >= passwordMinBytes && size <= passwordMaxBytes) return "";
    return messages.password_size.replace("{min}", passwordMinBytes).replace("{max}", passwordMaxBytes);
}
function completeIdentity() {
    heading(messages.set_password);
    paragraph(messages.credentials_help);
    form(messages.save_credentials, "identityComplete", block => {
        const options = {autocomplete: "new-password"};
        const password = field(block, messages.new_password, "password", "password", options);
        const repeat = field(block, messages.confirm_password, "password", "passwordConfirmation", options);
        return () => {
            password.setCustomValidity(passwordError(password.value));
            repeat.setCustomValidity(passwordError(repeat.value) ||
                (password.value === repeat.value ? "" : messages.password_mismatch));
            if (!block.reportValidity()) return;
            const input = {password: password.value, passwordConfirmation: repeat.value};
            password.value = ""; repeat.value = "";
            void submit("identityComplete", input);
        };
    });
}
function verifyAccount(state) {
    const preview = state.preview;
    if (!preview || preview.issuer !== configuration.issuer || !uuid.test(preview.organizationId) ||
        preview.organizationId === nil || !Array.isArray(preview.roles)) throw new Error();
    heading(messages.confirm_membership);
    account(state);
    const list = element("dl");
    detail(list, messages.organization, preview.organizationName);
    element("h2", messages.roles);
    if (preview.roles.length) {
        const roles = element("ul");
        for (const role of preview.roles) element("li", requiredText(role.label), roles);
    } else {
        paragraph(messages.no_roles);
    }
    paragraph(messages.join_notice);
    const details = element("details");
    element("summary", messages.technical_details, details);
    const identifiers = element("dl", null, details);
    detail(identifiers, messages.subject, state.account.subject);
    detail(identifiers, messages.issuer, preview.issuer);
    detail(identifiers, messages.organization_id, preview.organizationId);
    if (preview.roles.length) {
        element("h3", messages.role_identifiers, details);
        const keys = element("dl", null, details);
        for (const role of preview.roles) detail(keys, role.label, role.key);
    }
    post(messages.join, "confirm", {confirmation: requiredText(state.confirmation)});
    newAccount();
}
function originalBrowser() {
    paragraph(messages.original_browser);
}
function render(state) {
    view.replaceChildren();
    switch (state.step) {
    case "invitation":
        if (state.signInPending) {
            heading(messages.continue_invitation);
            paragraph(messages.login_pending);
            loginNotice(state); post(messages.continue_login, "login"); break;
        }
        invitationEntry(state); return;
    case "passwordSaved":
        if (state.completedPurpose === "registration") heading(messages.registration_saved);
        else if (state.completedPurpose === "password_recovery") heading(messages.recovery_saved);
        else heading(messages.password_saved);
        if (state.loginUnavailable) paragraph(messages.login_unavailable_help);
        paragraph(messages.saved_sign_in_help);
        loginNotice(state);
        post(messages.sign_in_to_invitation, "login");
        post(messages.leave_procedure, "cancel", {}, true);
        return;
    case "loginUnavailable":
        heading(messages.login_unavailable);
        paragraph(messages.login_unavailable_help);
        loginNotice(state); post(messages.sign_in_again, "login"); break;
    case "signedIn":
        heading(messages.continue_as_account);
        account(state); loginNotice(state); post(messages.review_offer, "status"); newAccount(); break;
    case "identityWaiting":
        heading(messages.check_mail);
        paragraph(messages.open_identity_mail); break;
    case "identityReady":
        completeIdentity(); break;
    case "sendReady":
        heading(messages.send_verification_heading);
        account(state); budget(state.remainingChallenges);
        if (state.remainingChallenges > 0) {
            paragraph(messages.send_deadline.replace("{deadline}", () => deadline(state.expiresAt)));
            post(messages.send_verification, "send", {confirmation: requiredText(state.confirmation)});
        } else {
            paragraph(messages.no_send_slots);
        }
        newAccount(); break;
    case "sendPending":
        heading(messages.pending_send);
        paragraph(messages.pending_send_help);
        post(messages.retry_send, "send", {confirmation: requiredText(state.confirmation)}); break;
    case "challengeWaiting":
        heading(messages.open_verification);
        paragraph(messages.complete_before.replace("{deadline}", () => deadline(state.expiresAt)));
        budget(state.remainingChallenges); originalBrowser();
        if (state.remainingChallenges > 0) post(messages.review_replacement, "status");
        newAccount(); break;
    case "proofReady":
        heading(messages.review_invitation);
        account(state); post(messages.show_details, "preview"); newAccount(); break;
    case "confirm":
        verifyAccount(state); break;
    case "acceptPending":
        heading(messages.check_acceptance);
        paragraph(messages.response_lost);
        post(messages.retry_accept, "confirm", {confirmation: requiredText(state.confirmation)}); break;
    case "metadataUnavailable":
        heading(messages.details_unavailable);
        paragraph(messages.contact_operator);
        if (state.expiresAt != null) paragraph(messages.deadline.replace("{deadline}", () => deadline(state.expiresAt)));
        button(messages.check_step, () => location.reload()); break;
    case "exhausted":
        heading(messages.exhausted);
        paragraph(messages.exhausted_help); break;
    case "expired":
        heading(messages.expired);
        paragraph(messages.expired_help);
        post(messages.remaining, "status"); break;
    case "restart":
        heading(messages.restart_heading);
        paragraph(messages.restart_help);
        post(messages.restart, "restart"); break;
    case "complete":
        heading(messages.accepted);
        paragraph(messages.accepted_help);
        if (state.canReturn === true) post(messages.return_to_app, "return"); return;
    case "unconfirmed":
        heading(messages.unconfirmed);
        paragraph(messages.unconfirmed_help); return;
    case "closed":
        heading(messages.closed);
        paragraph(messages.closed_help); return;
    case "unavailable":
        invalidLink(); return;
    default:
        throw new Error();
    }
    post(messages.leave_procedure, "cancel", {}, true);
}
