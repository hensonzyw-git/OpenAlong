"use strict";

for (const selector of document.querySelectorAll("[data-topics]")) {
  selector.addEventListener("change", () => {
    for (const record of selector.closest("[data-history]").querySelectorAll("[data-topic]")) {
      record.hidden = Boolean(selector.value && selector.value !== record.dataset.topic);
    }
  });
}

const landing = document.getElementById("landing");
const form = document.getElementById("signin");
if (form) {
  const zh = document.documentElement.lang === "zh-CN";
  const screens = zh ? {
    login: { title: "登录", submit: "登录" },
    register: {
      title: "凭邀请注册", submit: "注册并进入控制台",
      hint: "密码需 8 至 256 个字符。请避开常见密码、连续或重复字符及用户名。"
    },
    resume: {
      title: "继续开通", submit: "验证并继续开通",
      hint: "已设置密码但注册中断？请填写有效邀请码和原账号密码。"
    }
  } : {
    login: { title: "Sign in", submit: "Sign in" },
    register: {
      title: "Sign up", submit: "Create account",
      hint: "Use 8 to 256 characters. Avoid common passwords, sequences, repeated characters, and your username."
    },
    resume: {
      title: "Resume sign-up", submit: "Verify and continue",
      hint: "Already set a password? Enter a valid invitation code and your original username and password."
    }
  };
  const messages = {
    invalid_login: "Incorrect username or password.",
    invalid_input: "Check your details and try again.",
    invalid_username: "Use letters, numbers, and underscores. Start with a letter or underscore.",
    password_rejected: "Choose a stronger password. Avoid repeated characters, sequences, and your username.",
    username_taken: "This username is taken. If you already set a password, resume sign-up or sign in.",
    signin_pending: "Your request is still being processed. Please wait.",
    signin_limited: "Too many attempts. Please try again later.",
    signin_unavailable: "Sign-in is unavailable. Contact your administrator.",
    form_expired: "The form has been refreshed. Enter your password again.",
    already_signed_in: "You’re already signed in. Refresh to check your account.",
    identity_check_failed: "We couldn’t verify your sign-in. Please try again later.",
    not_enrolled: "If you haven’t finished signing up, use your invitation to resume. For a disabled account, contact your administrator.",
    invitation_required: "Check your invitation code or ask your administrator for a new one.",
    invitation_used: "This invitation has been used. Sign in or request a new invitation.",
    invitation_expired: "This invitation has expired. Request a new one.",
    invitation_revoked: "This invitation was revoked. Request a new one.",
    already_registered: "Your account is active. Sign in instead. Your invitation code is still unused.",
    temporarily_unavailable: "Sign-in is temporarily unavailable. Please try again later.",
    role_required: "Your account needs access to OpenAlong. Contact your administrator."
  };
  const get = id => document.getElementById(id);
  const modes = document.querySelector(".modes");
  const fields = form.querySelector("fieldset");
  const { username, password, invite } = form.elements;
  const title = get("title");
  const submit = get("submit-label");
  const feedback = get("feedback");
  const hint = get("hint");
  const access = get("access");
  const back = get("back-home");
  const homeTitle = document.title;
  let opener;
  let mode = "login";

  function clearError() {
    feedback.hidden = true;
    for (const field of [username, password, invite]) field.removeAttribute("aria-invalid");
  }

  function switchTo(next) {
    clearError();
    mode = next;
    const login = mode === "login";
    const creating = mode === "register";
    password.value = "";
    if (login) invite.value = "";
    invite.disabled = login;
    get("invite-row").hidden = login;
    const screen = screens[mode];
    get("password-label").textContent = creating
      ? (zh ? "设置密码" : "Create a password") : (zh ? "密码" : "Password");
    password.autocomplete = creating ? "new-password" : "current-password";
    hint.hidden = login;
    hint.textContent = screen.hint || "";
    title.textContent = screen.title;
    document.title = screen.title + " · OpenAlong";
    submit.textContent = screen.submit;
    get("prompt").hidden = !login;
    for (const button of modes.querySelectorAll("button")) {
      button.hidden = button.dataset.mode === mode || (login && button.dataset.mode === "resume");
    }
    (login ? username : invite).focus();
  }

  for (const button of landing.querySelectorAll("[data-entry]")) {
    button.addEventListener("click", () => {
      opener = button;
      landing.hidden = true;
      document.body.classList.add("public");
      access.hidden = false;
      fields.disabled = false;
      switchTo(button.dataset.entry);
    });
    button.hidden = false;
  }

  back.addEventListener("click", () => {
    fields.disabled = true;
    form.reset();
    clearError();
    access.hidden = true;
    document.body.classList.remove("public");
    document.title = homeTitle;
    landing.hidden = false;
    opener.focus();
  });

  modes.addEventListener("click", event => {
    if (!fields.disabled && event.target.dataset.mode) {
      switchTo(event.target.dataset.mode);
    }
  });

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (fields.disabled) return;
    clearError();
    const body = new URLSearchParams(new FormData(form));
    body.set("mode", mode);
    const label = submit.textContent;
    fields.disabled = true;
    back.disabled = true;
    modes.hidden = true;
    submit.textContent = zh ? "正在验证…" : "Verifying…";
    try {
      const response = await fetch("/login", {
        method: "POST", body, credentials: "same-origin", redirect: "error", cache: "no-store"
      });
      if (response.status === 204) {
        form.reset();
        location.replace("/console");
        return;
      }
      const {code, message, challenge} = await response.json();
      if (code === "form_expired") form.elements.challenge.value = challenge;
      const bad = code.startsWith("invitation_") ? invite :
        ["username_taken", "invalid_username"].includes(code) ? username :
        ["invalid_login", "password_rejected"].includes(code) ? password : null;
      if (bad) bad.setAttribute("aria-invalid", "true");
      feedback.textContent = zh ? message : (messages[code] || "We couldn’t complete your request. Please contact your administrator.");
    } catch {
      feedback.textContent = zh
        ? "暂时无法确认结果。已开通请直接登录，注册中断可选择「继续开通」。"
        : "We couldn’t confirm the result. If you have an account, sign in. Otherwise, choose Resume sign-up.";
    }
    password.value = "";
    submit.textContent = label;
    fields.disabled = false;
    back.disabled = false;
    modes.hidden = false;
    feedback.hidden = false;
    form.querySelector('[aria-invalid="true"]')?.focus();
  });

  modes.hidden = false;
}

// Keep a history snapshot from displaying the previous member's data.
window.addEventListener("pagehide", () => {
  form?.reset();
  document.body.hidden = true;
});
window.addEventListener("pageshow", event => {
  if (event.persisted) location.replace(landing ? "/" : "/console");
});

const memoryFilter = document.getElementById("memory-filter");
if (memoryFilter) {
  const normalize = value => value.normalize("NFKC").toLowerCase().trim();
  function filterMemories() {
    const term = normalize(memoryFilter.value);
    let count = 0;
    for (const group of document.querySelectorAll(".memory-group")) {
      const name = group.querySelector("h2").textContent;
      let matches = 0;
      for (const item of group.querySelectorAll(".preference")) {
        const text = [name, item.dataset.alias, item.querySelector("h3").textContent,
          item.querySelector("p").textContent].join(" ");
        item.hidden = !normalize(text).includes(term);
        if (!item.hidden) matches++;
      }
      count += matches;
      group.hidden = Boolean(term && !matches);
    }
    document.getElementById("memory-result").textContent =
      count + (term ? " 条匹配" : " 条生效");
  }
  memoryFilter.addEventListener("input", filterMemories);
  filterMemories();
}

// Preview and edits stay on this device. No network or browser storage.
for (const item of document.querySelectorAll("[data-diagnostic]")) {
  const summary = item.querySelector("textarea");
  const result = item.querySelector("[role=status]");
  function preview() {
    const fields = Array.from(item.querySelectorAll("input:checked"));
    summary.value = fields.map(field => field.value).join("\n");
    result.textContent = "";
  }
  item.addEventListener("change", event => {
    if (event.target.matches("input")) preview();
  });
  item.querySelector("[data-copy-summary]").addEventListener("click", async () => {
    if (!summary.value.trim()) return;
    try {
      await navigator.clipboard.writeText(summary.value);
      result.textContent = "已复制，尚未发送。";
    } catch {
      summary.select();
      result.textContent = "请手动复制所选内容。";
    }
  });
  item.querySelector("[data-cancel-summary]").addEventListener("click", () => {
    item.querySelectorAll("input").forEach(field => field.checked = field.defaultChecked);
    preview();
    item.open = false;
  });
  preview();
}
