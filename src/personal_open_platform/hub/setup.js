"use strict";
const host = document.getElementById("host");
const notice = document.getElementById("copied");
const zh = document.documentElement.lang === "zh-CN";
const copiedPrompt = zh ? "提示词已复制，请粘贴到目标 Agent。" : "Prompt copied. Paste it into your agent.";
const copied = zh ? "已复制" : "Copied";
function showClient() {
  for (const section of document.querySelectorAll("[data-host]")) {
    section.hidden = section.dataset.host !== host.value;
  }
  notice.textContent = "";
}
host.addEventListener("change", showClient);
showClient();
for (const button of document.querySelectorAll("[data-copy]")) {
  button.addEventListener("click", async () => {
    const content = document.getElementById(button.dataset.copy);
    try {
      await navigator.clipboard.writeText(content.textContent);
      notice.textContent = content.id === "prompt" ? copiedPrompt : copied;
    } catch {
      window.getSelection().selectAllChildren(content);
      notice.textContent = zh ? "已选中文字，请手动复制。" : "Text selected. Copy it manually.";
    }
    if (content.id !== "prompt") {
      button.dataset.label ||= button.textContent;
      button.textContent = notice.textContent;
      window.setTimeout(() => { button.textContent = button.dataset.label; }, 2000);
    }
  });
}
