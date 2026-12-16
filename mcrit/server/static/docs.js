/* The API reference page (#335): renders /openapi.json as the operations grouped by tag, with their parameters,
   request body and responses, a try-it-out form, and curl and McritClient snippets. Spec text only ever becomes
   text nodes, never markup. The apitoken lives in this page's memory: it is never stored, and it is sent only to
   this origin, with redirects refused. */
(function () {
  "use strict";

  var METHODS = ["get", "put", "post", "delete", "patch", "head", "options", "trace"];
  var READ_LIMIT = 65536;
  var TIMEOUT_MS = 60000;
  var NARROW = "(max-width: 759.98px)";
  var spec = null;
  var operations = [];
  var byId = new Map();
  var selected = null;
  var armed = null; // the operation whose write waits for its second click
  var token = "";
  var snippetTab = "curl";
  var groupsEl = document.getElementById("groups");
  var mainEl = document.getElementById("operation");
  var filterEl = document.getElementById("filter");
  var loadEl = document.getElementById("load-status");

  // ---- DOM helpers: children are nodes or text, never markup ----

  function append(node, child) {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) child.forEach(function (item) { append(node, item); });
    else node.appendChild(child instanceof Node ? child : document.createTextNode(String(child)));
  }

  function el(tag, props) {
    var node = document.createElement(tag);
    Object.keys(props || {}).forEach(function (name) {
      var value = props[name];
      if (value === false || value === null || value === undefined) return;
      node.setAttribute(name, value === true ? "" : String(value));
    });
    for (var i = 2; i < arguments.length; i++) append(node, arguments[i]);
    return node;
  }

  function cell(label, content) {
    return el("td", { "data-label": label }, content);
  }

  function table(headers, rows) {
    return el(
      "div",
      { class: "table-wrap" },
      el(
        "table",
        { class: "stack" },
        el("thead", null, el("tr", null, headers.map(function (header) { return el("th", { scope: "col" }, header); }))),
        el("tbody", null, rows),
      ),
    );
  }

  function section(title, content) {
    return el("section", null, el("h2", null, title), content);
  }

  // ---- the spec ----

  function resolve(node) {
    var current = node;
    for (var depth = 0; depth < 8 && current && typeof current.$ref === "string"; depth++) {
      current = current.$ref.replace(/^#\//, "").split("/").reduce(function (target, part) {
        return target ? target[decodeURIComponent(part).replace(/~1/g, "/").replace(/~0/g, "~")] : undefined;
      }, spec);
    }
    return current || {};
  }

  function refName(schema) {
    return schema && typeof schema.$ref === "string" ? schema.$ref.split("/").pop() : "";
  }

  function typeText(schema) {
    var resolved = resolve(schema);
    if (resolved.anyOf) return resolved.anyOf.map(typeText).join(" or ");
    var text = resolved.type || (resolved.enum ? "enum" : "any");
    if (resolved.format) text += " (" + resolved.format + ")";
    if (resolved.enum) text += ": " + resolved.enum.map(String).join(", ");
    return text;
  }

  function parse(doc) {
    var list = [];
    Object.keys(doc.paths || {}).forEach(function (path) {
      var item = doc.paths[path];
      Object.keys(item).forEach(function (key) {
        if (METHODS.indexOf(key) < 0) return;
        var raw = item[key];
        var security = raw.security !== undefined ? raw.security : doc.security || [];
        var body = raw.requestBody ? resolve(raw.requestBody) : null;
        var type = body ? Object.keys(body.content || {})[0] : "";
        list.push({
          id: raw.operationId,
          method: key.toUpperCase(),
          path: path,
          tags: raw.tags || [],
          description: raw.description || "",
          parameters: (raw.parameters || []).map(resolve),
          body: body && {
            type: type,
            schema: body.content[type].schema,
            example: body.content[type].example,
            required: body.required === true,
            description: body.description || "",
          },
          responses: Object.keys(raw.responses || {}).map(function (code) {
            var response = resolve(raw.responses[code]);
            var media = response.content ? response.content[Object.keys(response.content)[0]] : null;
            return {
              code: code,
              description: response.description || "",
              type: media ? Object.keys(response.content)[0] : "",
              body: media ? refName(media.schema) || typeText(media.schema) : "none",
            };
          }),
          client: raw["x-mcrit-client"] || "",
          job: raw["x-mcrit-job"] === true,
          secured: security.length > 0,
        });
      });
    });
    return list;
  }

  function groupsOf(doc) {
    var tags = doc.tags || [];
    return tags
      .filter(function (tag) { return !tag.parent; })
      .map(function (tag) {
        return {
          name: tag.name,
          children: tags.filter(function (child) { return child.parent === tag.name; }).map(function (child) { return child.name; }),
        };
      });
  }

  function badgeClass(method) {
    return ["GET", "POST", "PUT", "DELETE"].indexOf(method) >= 0 ? method : "other";
  }

  function isWrite(op) {
    return op.method !== "GET" || op.job;
  }

  // ---- the sidebar ----

  function opsList(list) {
    return el(
      "ul",
      { class: "ops" },
      list.map(function (op) {
        var button = el(
          "button",
          { class: "op-button", type: "button", "aria-current": op === selected ? "true" : false },
          el("span", { class: "method " + badgeClass(op.method) }, op.method),
          el("span", null, op.path),
        );
        button.addEventListener("click", function () {
          location.hash = "#" + encodeURIComponent(op.id);
          if (window.matchMedia(NARROW).matches) mainEl.scrollIntoView({ block: "start" });
        });
        return el("li", null, button);
      }),
    );
  }

  function renderSidebar() {
    var query = filterEl.value.trim().toLowerCase();
    var shown = function (op) {
      return !query || [op.method, op.path, op.id, op.client, op.tags.join(" ")].join(" ").toLowerCase().indexOf(query) >= 0;
    };
    var nodes = [];
    groupsOf(spec).forEach(function (group) {
      var own = operations.filter(function (op) { return op.tags.indexOf(group.name) >= 0 && shown(op); });
      var nested = group.children.map(function (name) {
        return {
          name: name,
          list: operations.filter(function (op) { return op.tags.indexOf(name) >= 0 && shown(op); }),
        };
      });
      var total = own.length + nested.reduce(function (count, item) { return count + item.list.length; }, 0);
      if (!total) return;
      nodes.push(el("h2", { class: "group-title" }, group.name + " · " + total));
      if (own.length) nodes.push(opsList(own));
      nested.forEach(function (item) {
        if (item.list.length) nodes.push(el("h3", { class: "group-title nested" }, item.name + " · " + item.list.length), opsList(item.list));
      });
    });
    if (!nodes.length) nodes.push(el("p", { class: "muted" }, "No operation matches “" + filterEl.value + "”."));
    groupsEl.replaceChildren.apply(groupsEl, nodes);
  }

  // ---- the operation ----

  // a docstring's code spans and its links to other operations (#operationId); the rest is plain text
  function inline(parent, text) {
    var pattern = /``([^`]+)``|`([^`]+)`|\[([^\]]+)\]\(#([^)\s]+)\)/g;
    var last = 0;
    var match;
    while ((match = pattern.exec(text))) {
      if (match.index > last) parent.appendChild(document.createTextNode(text.slice(last, match.index)));
      if (match[3] === undefined) parent.appendChild(el("code", null, match[1] || match[2]));
      else parent.appendChild(el("a", { href: "#" + encodeURIComponent(match[4]) }, match[3]));
      last = pattern.lastIndex;
    }
    if (last < text.length) parent.appendChild(document.createTextNode(text.slice(last)));
  }

  // a single line of spec text, with its code spans
  function rich(text) {
    var span = el("span");
    inline(span, String(text || ""));
    return span;
  }

  function description(text) {
    var box = el("div", { class: "description" });
    String(text || "")
      .split(/\n\s*\n/)
      .forEach(function (paragraph) {
        var p = el("p");
        inline(p, paragraph.replace(/\s*\n\s*/g, " ").trim());
        box.appendChild(p);
      });
    return box;
  }

  function chips(op) {
    var items = [el("span", { class: "chip" }, "Group ", el("b", null, op.tags.join(" / ")))];
    if (op.client) items.push(el("span", { class: "chip" }, "Client ", el("b", { class: "mono" }, op.client)));
    if (op.job) {
      var result = operations.find(function (other) { return other.method === "GET" && other.path === "/jobs/{job_id}/result"; });
      items.push(
        el(
          "span",
          { class: "chip" },
          "Schedules a job → ",
          el("a", { href: result ? "#" + encodeURIComponent(result.id) : "#" }, "GET /jobs/{job_id}/result"),
        ),
      );
    }
    if (isWrite(op)) items.push(el("span", { class: "chip" }, el("span", null, el("b", null, "Writes"), ": asks before sending")));
    return el("div", { class: "chips" }, items);
  }

  function parametersSection(op) {
    if (!op.parameters.length) return section("Parameters", el("p", { class: "muted" }, "None."));
    var rows = op.parameters.map(function (param) {
      return el(
        "tr",
        null,
        cell("Name", [el("code", null, param.name), param.required ? el("span", { class: "required" }, " *") : null]),
        cell("In", param["in"]),
        cell("Type", typeText(param.schema)),
        cell("Description", rich(param.description)),
      );
    });
    return section("Parameters", table(["Name", "In", "Type", "Description"], rows));
  }

  function bodySection(body) {
    var schema = resolve(body.schema);
    var nodes = [el("p", { class: "muted" }, (body.required ? "Required" : "Optional") + ", sent as " + body.type + (body.description ? ". " + body.description : "."))];
    if (schema.properties) {
      nodes.push(
        table(
          ["Name", "Type", "Description"],
          Object.keys(schema.properties).map(function (name) {
            var property = schema.properties[name];
            return el("tr", null, cell("Name", el("code", null, name)), cell("Type", typeText(property)), cell("Description", rich(resolve(property).description)));
          }),
        ),
      );
    }
    if (body.example !== undefined) nodes.push(el("pre", null, typeof body.example === "string" ? body.example : JSON.stringify(body.example, null, 2)));
    return section("Request body", nodes);
  }

  function responsesSection(op) {
    var rows = op.responses.map(function (response) {
      return el(
        "tr",
        null,
        cell("Code", el("code", null, response.code)),
        cell("Description", rich(response.description)),
        cell("Body", [response.body, response.type ? el("div", { class: "muted" }, response.type) : null]),
      );
    });
    return section("Responses", table(["Code", "Description", "Body"], rows));
  }

  // ---- try it out ----

  function parameterField(param) {
    var schema = resolve(param.schema);
    var group = param["in"] === "path" ? "path" : param["in"] === "header" ? "header" : "query";
    var current = param.example === undefined ? "" : String(param.example);
    var label = param.name + (param.required ? " *" : "");
    var control;
    if (schema.type === "boolean" || schema.enum) {
      var values = schema.type === "boolean" ? ["true", "false"] : schema.enum.map(String);
      control = el(
        "select",
        { name: group + ":" + param.name },
        el("option", { value: "" }, "not set"),
        values.map(function (value) { return el("option", { value: value, selected: value === current }, value); }),
      );
    } else {
      control = el("input", {
        type: "text",
        name: group + ":" + param.name,
        value: current,
        required: group === "path" && param.required,
        autocomplete: "off",
        spellcheck: "false",
      });
    }
    return el("label", { class: "field" }, el("span", null, label), control);
  }

  function bodyField(body) {
    if (body.type === "application/octet-stream") {
      return el(
        "label",
        { class: "field" },
        el("span", null, "binary body" + (body.required ? " *" : "")),
        el("input", { type: "file", name: "file", required: body.required }),
      );
    }
    var text = body.example === undefined ? "" : typeof body.example === "string" ? body.example : JSON.stringify(body.example, null, 2);
    return el(
      "label",
      { class: "field" },
      el("span", null, "request body, " + body.type + (body.required ? " *" : "")),
      el("textarea", { name: "body", spellcheck: "false", required: body.required }, text),
    );
  }

  function readInput(form) {
    var input = { path: {}, query: {}, header: {}, body: "", file: null };
    Array.prototype.forEach.call(form.elements, function (control) {
      var parts = control.name.split(":");
      if (parts.length === 2) input[parts[0]][parts[1]] = control.value;
      else if (control.name === "body") input.body = control.value;
      else if (control.name === "file") input.file = control.files.length ? control.files[0] : null;
    });
    return input;
  }

  function requestUrl(op, input) {
    var query = new URLSearchParams();
    op.parameters.forEach(function (param) {
      if (param["in"] === "query" && input.query[param.name]) query.append(param.name, input.query[param.name]);
    });
    var path = op.path.replace(/\{([^}]+)\}/g, function (_match, name) {
      return encodeURIComponent(input.path[name] || "");
    });
    var text = query.toString();
    return path + (text ? "?" + text : "");
  }

  function note(output, text, failed) {
    output.replaceChildren(el("p", { class: failed ? "failed notice" : "notice" }, text));
    output.hidden = false;
  }

  function prettyBody(text, type) {
    if (/json/.test(type)) {
      try {
        text = JSON.stringify(JSON.parse(text), null, 2);
      } catch (error) {
        // not JSON after all: shown as it came
      }
    }
    return text.length > READ_LIMIT ? text.slice(0, READ_LIMIT) + "\n… " + (text.length - READ_LIMIT) + " more characters not shown" : text;
  }

  // sends the request; returns its promise, or undefined when it was refused before sending
  function send(op, input, output) {
    var url = new URL(requestUrl(op, input), location.href);
    if (url.origin !== location.origin) return note(output, "Refused: the request would leave this origin.", true);
    var headers = { Accept: "application/json, application/octet-stream;q=0.9, */*;q=0.5" };
    var init = { method: op.method, headers: headers, cache: "no-store", credentials: "same-origin", redirect: "error" };
    if (token) headers.apitoken = token;
    if (input.header.username) headers.username = input.header.username;
    if (op.body) {
      if (op.body.type === "application/octet-stream") {
        if (!input.file) return note(output, "Choose a file to send.", true);
        init.body = input.file;
        headers["Content-Type"] = op.body.type;
      } else if (input.body) {
        if (/json/.test(op.body.type)) {
          try {
            JSON.parse(input.body);
          } catch (error) {
            return note(output, "The body is not JSON: " + error.message, true);
          }
        }
        init.body = input.body;
        headers["Content-Type"] = op.body.type;
      } else if (op.body.required) {
        return note(output, "The request body is required.", true);
      }
    }
    var controller = new AbortController();
    var timer = setTimeout(function () { controller.abort(); }, TIMEOUT_MS);
    init.signal = controller.signal;
    var started = performance.now();
    note(output, "Sending…");
    return fetch(url.href, init)
      .then(function (response) {
        var type = response.headers.get("Content-Type") || "";
        var head = el(
          "div",
          { class: "result-line" },
          el("span", { class: response.ok ? "ok" : "failed" }, response.status + " " + response.statusText),
          el("span", null, Math.round(performance.now() - started) + " ms"),
          el("span", null, type || "no content type"),
        );
        if (/json|text\//.test(type)) {
          return response.text().then(function (text) {
            output.replaceChildren(head, el("pre", null, prettyBody(text, type)));
          });
        }
        return response.blob().then(function (blob) {
          output.replaceChildren(head, el("p", { class: "notice" }, "A body of " + blob.size + " bytes, not shown."));
        });
      })
      .catch(function (error) {
        note(output, "Not answered: " + (error.name === "AbortError" ? "the request timed out" : error.message) + ".", true);
      })
      .finally(function () {
        clearTimeout(timer);
      });
  }

  function tryForm(op, onChange) {
    var fields = op.parameters
      .filter(function (param) { return param["in"] !== "header" || param.name === "username"; })
      .map(parameterField);
    if (op.body) fields.push(bodyField(op.body));
    var notes = [];
    if (op.job && op.method === "GET") {
      notes.push(
        el(
          "p",
          { class: "notice" },
          "Without MCRIT_AUTH_TOKEN the server refuses a job-scheduling GET from a browser: use curl or McritClient for those, or send the apitoken.",
        ),
      );
    }
    if (op.secured) {
      fields.push(
        el(
          "label",
          { class: "field" },
          el("span", null, "apitoken"),
          el("input", { type: "password", name: "apitoken", autocomplete: "off", spellcheck: "false", value: token, "aria-describedby": "token-note" }),
        ),
      );
      notes.push(el("p", { class: "notice", id: "token-note" }, "Kept in this page only: never stored, and sent only to this origin, as the apitoken header."));
    }
    var output = el("div", { class: "result", "aria-live": "polite", hidden: true });
    var status = el("p", { class: "notice", role: "status" });
    var button = el("button", { class: "primary", type: "submit" }, "Send");
    var form = el("form", { class: "try" }, el("h2", null, "Try it"), notes, el("div", { class: "fields" }, fields), el("div", { class: "row" }, button, status), output);
    function changed() {
      armed = null;
      status.textContent = "";
      onChange(readInput(form));
    }
    form.addEventListener("input", function (event) {
      if (event.target.name === "apitoken") token = event.target.value;
      changed();
    });
    form.addEventListener("change", changed);
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      if (!form.reportValidity()) return;
      if (isWrite(op) && armed !== op) {
        armed = op;
        status.className = "notice warn";
        status.textContent =
          op.job && op.method === "GET" ? "This GET schedules a job. Press Send again to confirm." : "This " + op.method + " changes data. Press Send again to confirm.";
        return;
      }
      armed = null;
      status.className = "notice";
      status.textContent = "";
      var pending = send(op, readInput(form), output);
      if (pending) {
        button.disabled = true;
        pending.finally(function () { button.disabled = false; });
      }
    });
    return form;
  }

  // ---- snippets: curl, and the McritClient call ----

  function shellQuote(text) {
    return "'" + String(text).replace(/'/g, "'\\''") + "'";
  }

  function curl(op, input) {
    var args = [];
    if (op.method !== "GET") args.push("-X " + op.method);
    if (op.secured) args.push('-H "apitoken: $MCRIT_TOKEN"');
    if (op.body && op.body.type === "application/octet-stream") {
      args.push("--data-binary @binary.bin");
    } else if (op.body && input.body) {
      if (/json/.test(op.body.type)) args.push('-H "Content-Type: ' + op.body.type + '"');
      args.push("--data " + shellQuote(input.body));
    }
    args.push(shellQuote(location.origin + requestUrl(op, input)));
    return "curl " + args.join(" \\\n  ");
  }

  function pythonValue(param, input) {
    var raw = (param["in"] === "path" ? input.path : input.query)[param.name] || (param.example === undefined ? "" : String(param.example));
    var type = resolve(param.schema).type;
    if (type === "boolean") return raw === "true" ? "True" : "False";
    if (type === "integer" && /^-?\d+$/.test(raw)) return raw;
    return JSON.stringify(raw === "" ? "<" + param.name + ">" : raw);
  }

  function python(op, input) {
    var lines = op.secured ? ["import os", ""] : [];
    lines.push("from mcrit.client.McritClient import McritClient", "");
    lines.push("client = McritClient(" + JSON.stringify(location.origin) + (op.secured ? ', apitoken=os.environ["MCRIT_TOKEN"]' : "") + ")");
    if (!op.client) return lines.concat("# No McritClient method calls this route yet.").join("\n");
    var args = op.parameters
      .filter(function (param) { return param["in"] === "path" || (param["in"] === "query" && param.required); })
      .map(function (param) { return pythonValue(param, input); });
    var call = "client." + op.client + "(" + args.join(", ") + ")";
    if (op.job) lines.push("job_id = " + call, "result = client.awaitResult(job_id)");
    else lines.push("result = " + call);
    if (op.body || op.parameters.some(function (param) { return param["in"] === "query" && !param.required; })) {
      lines.push("# further options: see the docstring of McritClient." + op.client);
    }
    return lines.join("\n");
  }

  function snippetBlock(op) {
    var current = { path: {}, query: {}, header: {}, body: "", file: null };
    var pre = el("pre", { role: "tabpanel", tabindex: "0" });
    function render() {
      pre.textContent = snippetTab === "curl" ? curl(op, current) : python(op, current);
    }
    var tabs = ["curl", "python"].map(function (name) {
      var button = el("button", { type: "button", role: "tab", "aria-selected": name === snippetTab ? "true" : "false" }, name === "curl" ? "curl" : "Python");
      button.addEventListener("click", function () {
        snippetTab = name;
        tabs.forEach(function (other) { other.setAttribute("aria-selected", other === button ? "true" : "false"); });
        render();
      });
      return button;
    });
    render();
    return {
      node: section("Examples", [el("div", { class: "tabs", role: "tablist", "aria-label": "Snippet language" }, tabs), pre]),
      update: function (input) {
        current = input;
        render();
      },
    };
  }

  // ---- the page ----

  function render(op) {
    var snippet = snippetBlock(op);
    var form = tryForm(op, function (input) { snippet.update(input); });
    snippet.update(readInput(form));
    var parts = [
      el("div", { class: "op-title" }, el("span", { class: "method " + badgeClass(op.method) }, op.method), el("h1", { id: "op-title" }, op.path)),
      description(op.description),
      chips(op),
      parametersSection(op),
    ];
    if (op.body) parts.push(bodySection(op.body));
    parts.push(form, snippet.node, responsesSection(op));
    mainEl.replaceChildren.apply(mainEl, parts);
    document.title = op.method + " " + op.path + " – MCRIT API";
  }

  function select(op) {
    selected = op;
    armed = null;
    renderSidebar();
    render(op);
  }

  function fromHash() {
    var id;
    try {
      id = decodeURIComponent(location.hash.slice(1));
    } catch (error) {
      return null;
    }
    return byId.get(id) || null;
  }

  function start(doc) {
    spec = doc;
    operations = parse(doc);
    operations.forEach(function (op) { byId.set(op.id, op); });
    var version = document.getElementById("api-version");
    version.textContent = "v" + ((doc.info || {}).version || "?");
    version.hidden = false;
    var openapi = document.getElementById("openapi-version");
    openapi.textContent = "OpenAPI " + (doc.openapi || "?");
    openapi.hidden = false;
    loadEl.remove();
    filterEl.addEventListener("input", renderSidebar);
    window.addEventListener("hashchange", function () {
      var op = fromHash();
      if (op && op !== selected) select(op);
    });
    select(fromHash() || operations[0]);
  }

  fetch("/openapi.json", { headers: { Accept: "application/json" }, cache: "no-cache", credentials: "same-origin" })
    .then(function (response) {
      if (!response.ok) throw new Error("HTTP " + response.status);
      return response.json();
    })
    .then(start)
    .catch(function (error) {
      loadEl.textContent = "Could not load /openapi.json: " + error.message + ".";
      loadEl.className = "failed";
    });
})();
