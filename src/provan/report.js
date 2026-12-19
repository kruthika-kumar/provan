const scenarios = [...document.querySelectorAll("#explore article")];
const switches = document.getElementById("switches");
if (scenarios.length > 1) {
  scenarios.forEach((item, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = item.querySelector("h3").textContent.split(" · ")[0];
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
  switches.firstElementChild.click();
}
document.querySelectorAll('a[href^="#src-"]').forEach(link => {
  link.addEventListener("click", () => {
    const target = document.getElementById(link.hash.slice(1));
    if (target) target.open = true;
  });
});
const copy = document.getElementById("copy");
if (copy) {
  const request = document.getElementById("request");
  const status = document.getElementById("status");
  request.addEventListener("input", () => {
    document.querySelector(".print").textContent = request.value;
    const next = document.getElementById("next-request");
    if (next) next.textContent = request.value;
    status.textContent = "";
  });
  copy.hidden = false;
  copy.addEventListener("click", async () => {
    const saveButton = document.getElementById("save");
    const selected = saveButton.dataset.recheck === "true" ? (saveButton.dataset.fixed || "question") : (document.getElementById("selection")?.textContent || "question");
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
}
const save = document.getElementById("save");
if (save) {
  save.hidden = false;
  save.addEventListener("click", () => {
    const selected = document.querySelector("#explore article:not([hidden]) h3");
    const handoff = {version: 1, report: save.dataset.report,
      scenario: save.dataset.recheck === "true" ? (save.dataset.fixed || null) : (selected ? selected.textContent.split(" · ")[0] : null),
      request: document.getElementById("request").value};
    const status = document.getElementById("status");
    if (!handoff.request.trim() || [...handoff.request].length > 4000) {
      status.textContent = "Enter a request of up to 4,000 characters.";
      return;
    }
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
