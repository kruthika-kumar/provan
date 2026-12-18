const scenarios = [...document.querySelectorAll("article")];
const switches = document.getElementById("switches");
if (scenarios.length > 1) {
  scenarios.forEach((item, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = item.querySelector("h3").textContent.split(" · ")[0];
    button.addEventListener("click", () => {
      scenarios.forEach((other, i) => {
        other.hidden = i !== index;
        switches.children[i].setAttribute("aria-pressed", String(i === index));
      });
    });
    switches.append(button);
  });
  switches.firstElementChild.click();
}
document.querySelectorAll(".values a").forEach(link => {
  link.addEventListener("click", () => {
    document.getElementById(link.hash.slice(1)).open = true;
  });
});
const copy = document.getElementById("copy");
if (copy) {
  const request = document.getElementById("request");
  const status = document.getElementById("status");
  request.addEventListener("input", () => {
    document.querySelector(".print").textContent = request.value;
    status.textContent = "";
  });
  copy.hidden = false;
  copy.addEventListener("click", async () => {
    const content = request.value + "\n\n" + document.getElementById("context").textContent;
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
let closed;
window.addEventListener("beforeprint", () => {
  closed = document.querySelectorAll("details:not([open])");
  closed.forEach(item => { item.open = true; });
});
window.addEventListener("afterprint", () => closed?.forEach(item => { item.open = false; }));
