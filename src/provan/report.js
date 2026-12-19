const scenarios = [...document.querySelectorAll("#explore article")];
const switches = document.getElementById("switches");
if (scenarios.length > 1) {
  scenarios.forEach((item, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = item.dataset.case;
    button.addEventListener("click", () => {
      const selection = document.getElementById("selection");
      if (selection) selection.textContent = button.textContent;
      scenarios.forEach((other, i) => {
        other.hidden = i !== index;
        switches.children[i].setAttribute("aria-pressed", String(i === index));
      });
    });
    switches.append(button);
  });
  const initial = scenarios.findIndex(item => item.dataset.case === switches.dataset.case);
  switches.children[Math.max(0, initial)].click();
}
document.querySelectorAll('a[href^="#src-"]').forEach(link => {
  link.addEventListener("click", () => {
    const target = document.getElementById(link.hash.slice(1));
    if (target) target.open = true;
  });
});
const copy = document.getElementById("copy");
const save = document.getElementById("save");
if (copy && save) {
  const request = document.getElementById("request");
  const status = document.getElementById("status");
  request.addEventListener("input", () => {
    document.querySelector(".print").textContent = request.value;
    const next = document.getElementById("next-request");
    if (next) next.textContent = request.value;
    status.textContent = "";
  });
  function validRequest() {
    if (!request.value.trim() || [...request.value].length > 4000) {
      status.textContent = "Enter a request of up to 4,000 characters.";
      return false;
    }
    if (/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(request.value.replace(/[\n\t]/g, ""))) {
      status.textContent = "The request contains a hidden character. Remove it and try again.";
      return false;
    }
    return true;
  }
  const selectedCase = () => save.dataset.recheck === "true"
    ? save.dataset.fixed || null
    : document.getElementById("selection")?.textContent || null;
  copy.hidden = false;
  copy.addEventListener("click", async () => {
    if (!validRequest()) return;
    const selected = selectedCase() || "question";
    const content = request.value + "\n\nSelected recheck case · " + selected + "\n\n" + document.getElementById("context").textContent;
    try {
      await navigator.clipboard.writeText(content);
      status.textContent = "Copied request and context.";
    } catch {
      const manual = document.createElement("textarea");
      manual.readOnly = true;
      manual.setAttribute("aria-label", "Request and context for manual copy");
      manual.value = content;
      copy.after(manual);
      manual.select();
      status.textContent = "Use your keyboard to copy the selected text.";
      manual.addEventListener("blur", () => manual.remove(), {once: true});
    }
  });
  save.hidden = false;
  save.addEventListener("click", () => {
    if (!validRequest()) return;
    const handoff = {version: 1, report: save.dataset.report,
      scenario: selectedCase(), request: request.value};
    const url = URL.createObjectURL(new Blob([JSON.stringify(handoff, null, 2)], {type: "application/json"}));
    const link = document.createElement("a");
    link.href = url;
    link.download = save.dataset.recheck === "true" ? "update.json" : "handoff.json";
    link.click();
    status.textContent = "Download requested. Keep " + link.download + " with this record.json.";
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
}
let closed;
window.addEventListener("beforeprint", () => {
  closed = document.querySelectorAll("details:not([open])");
  closed.forEach(item => { item.open = true; });
});
window.addEventListener("afterprint", () => closed?.forEach(item => { item.open = false; }));
