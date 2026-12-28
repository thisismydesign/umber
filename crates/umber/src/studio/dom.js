import { written } from "./api.js";

// Elements. What anybody has stored goes in as text and never as markup; the page's policy sees to it as well.

export const $ = (id) => document.getElementById(id);

/** An element with properties, attributes under `at`, and children; what is nothing is left out. */
export function h(tag, props = {}, ...children) {
  const { at = {}, ...own } = props;
  const element = Object.assign(document.createElement(tag), own);
  for (const [name, value] of Object.entries(at)) element.setAttribute(name, value);
  element.append(...children.flat(3).filter((child) => child != null && child !== false));
  return element;
}

/** Whether a form, or a part of it, is in the dialog that is open: somebody may have closed it, and opened another. */
export const isOpen = (part) => $("dialog").open && $("dialog").contains(part);

/** Runs what a click or a submitted form asks for, once at a time, and says what goes wrong where it was asked. */
export function act(work) {
  let busy = false;
  return async (event) => {
    event.preventDefault();
    if (busy) return;
    busy = true;
    const { currentTarget: here } = event;
    const form = here.closest("dialog form");
    const buttons = here.tagName === "FORM" ? here.querySelectorAll("button:not([type])") : [here];
    for (const button of buttons) button.disabled = true;
    try {
      form?.querySelector(".problem").replaceChildren();
      await work(event, form);
    } catch (error) {
      // An open dialog covers all else, for whoever sees and whoever does not.
      if (form && isOpen(form)) form.querySelector(".problem").replaceChildren(error.message);
      else say(error.message, true);
    } finally {
      busy = false;
      for (const button of buttons) button.disabled = false;
    }
  };
}

export const button = (text, work, className = "") =>
  h("button", { type: "button", className, onclick: act(work) }, text);

export function say(text, bad = false) {
  $("toast").textContent = text;
  $("toast").className = bad ? "shown bad" : "shown";
  clearTimeout(say.timer);
  say.timer = setTimeout(() => ($("toast").className = ""), bad ? 8000 : 3000);
}

export const field = (text, control) => h("label", {}, h("span", {}, text), control);

export const select = (name, options, chosen, props = {}) =>
  h(
    "select",
    { name, ...props },
    options.map((option) => {
      const [value, text] = Array.isArray(option) ? option : [option, option];
      return h("option", { value, selected: value === chosen }, text);
    }),
  );

/** A dialog; `work` gets the form's fields when it is submitted, and then it closes. */
export function ask(title, content, submit, work) {
  const form = h("form", {}, h("h2", {}, title), content);
  form.append(
    h("p", { className: "bad problem", at: { role: "alert" } }),
    h(
      "footer",
      {},
      submit && h("button", {}, submit),
      h(
        "button",
        { type: "button", className: "quiet", onclick: () => close(form) },
        submit ? "Cancel" : "Close",
      ),
    ),
  );
  form.onsubmit = act(async () => {
    await work(new FormData(form));
    close(form);
  });
  $("dialog").replaceChildren(form);
  if (!$("dialog").open) $("dialog").showModal();
}
export const close = (form) => isOpen(form) && $("dialog").close();

/** How much there is, and the way to the next and the last of it. */
export const pager = (count, page, pages, turn) =>
  h(
    "div",
    { className: "row" },
    h("span", {}, count),
    page > 1 && button("Back", () => turn(page - 1), "quiet"),
    pages > 1 && h("span", {}, `page ${page} of ${pages}`),
    page < pages && button("Next", () => turn(page + 1), "quiet"),
  );

/** A table; a column is a heading and what to show of a row. */
export function table(columns, rows, empty = "Nothing here.", className = "") {
  if (!rows.length) return h("p", { className: "empty" }, empty);
  return h(
    "div",
    { className: "scroll", tabIndex: 0 },
    h(
      "table",
      { className },
      h(
        "thead",
        {},
        h(
          "tr",
          {},
          columns.map(([heading]) => h("th", {}, heading)),
        ),
      ),
      h(
        "tbody",
        {},
        rows.map((row) =>
          h(
            "tr",
            {},
            columns.map(([, show]) => h("td", {}, show(row))),
          ),
        ),
      ),
    ),
  );
}

/** A value of any type as text, no longer than `most`. */
export function shown(value, most = 120) {
  if (value === null || value === undefined) return h("i", {}, "NULL");
  const text = written(value);
  return text.length > most ? `${text.slice(0, most)}…` : text;
}

export const when = (time) => (time ? new Date(time).toLocaleString() : "never");
export const size = (bytes) => {
  const step = Math.min(4, Math.floor(Math.log2(Math.max(bytes, 1)) / 10));
  return `${+(bytes / 1024 ** step).toFixed(1)} ${["B", "KiB", "MiB", "GiB", "TiB"][step]}`;
};
