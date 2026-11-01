/* 接口文档页渲染逻辑：读 /api/openapi.json，按 tag 分组展示。
   独立文件（非内联）以便响应头启用 CSP script-src 'self'。 */
(function () {
  "use strict";

  var docs = document.getElementById("docs");
  var filter = document.getElementById("filter");
  var specUrl = (docs.dataset && docs.dataset.specUrl) || "/api/openapi.json";
  var spec = null;

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function paramsTable(params) {
    if (!params || !params.length) return null;
    var table = el("table");
    var head = el("tr");
    ["参数", "位置", "必填", "类型", "说明"].forEach(function (t) {
      head.appendChild(el("th", null, t));
    });
    table.appendChild(head);
    params.forEach(function (p) {
      var row = el("tr");
      var nameCell = el("td");
      nameCell.appendChild(el("code", null, p.name));
      row.appendChild(nameCell);
      row.appendChild(el("td", null, p.in || "query"));
      row.appendChild(el("td", null, p.required ? "是" : "否"));
      var type = (p.schema && (p.schema.type || (p.schema.enum ? "enum" : ""))) || "";
      var extra = p.schema && p.schema.enum ? " (" + p.schema.enum.join("|") + ")" : "";
      row.appendChild(el("td", null, type + extra));
      row.appendChild(el("td", null, p.description || (p.schema && p.schema.example) || ""));
      table.appendChild(row);
    });
    return table;
  }

  function requestBodyTable(body) {
    if (!body) return null;
    var schemaRef = body.content && body.content["application/json"] &&
      body.content["application/json"].schema;
    var name = schemaRef && schemaRef.$ref ? schemaRef.$ref.split("/").pop() : "";
    var schema = name && spec.components && spec.components.schemas[name];
    if (!schema || !schema.properties) return null;
    var table = el("table");
    var head = el("tr");
    ["字段", "类型", "说明"].forEach(function (t) { head.appendChild(el("th", null, t)); });
    table.appendChild(head);
    Object.keys(schema.properties).forEach(function (key) {
      var prop = schema.properties[key];
      var row = el("tr");
      var cell = el("td");
      cell.appendChild(el("code", null, key));
      row.appendChild(cell);
      row.appendChild(el("td", null, prop.type || (prop.enum ? "enum" : "")));
      var desc = prop.description || (prop.example !== undefined ? String(prop.example) : "");
      row.appendChild(el("td", null, desc + (prop.enum ? " [" + prop.enum.join("|") + "]" : "")));
      table.appendChild(row);
    });
    return table;
  }

  function operationCard(item) {
    var details = el("details", "op");
    var summary = el("summary");
    summary.appendChild(el("span",
      "method" + (item.method === "post" ? " post" : ""), item.method.toUpperCase()));
    summary.appendChild(el("span", "path", item.path));
    summary.appendChild(el("span", "summary", item.op.summary || ""));
    details.appendChild(summary);

    var body = el("div", "body");
    if (item.op.description) body.appendChild(el("p", "desc", item.op.description));
    var params = paramsTable(item.op.parameters);
    if (params) body.appendChild(params);
    if (item.op.requestBody) {
      body.appendChild(el("p", "desc", "请求体：application/json"));
      var table = requestBodyTable(item.op.requestBody);
      if (table) body.appendChild(table);
    }
    var codes = Object.keys(item.op.responses || {});
    if (codes.length) body.appendChild(el("p", "desc", "响应码：" + codes.join(" / ")));
    details.appendChild(body);
    return details;
  }

  function render() {
    var keyword = (filter.value || "").trim().toLowerCase();
    docs.innerHTML = "";
    var groups = {};
    Object.keys(spec.paths).forEach(function (path) {
      Object.keys(spec.paths[path]).forEach(function (method) {
        var op = spec.paths[path][method];
        var tags = (op.tags && op.tags.length) ? op.tags : ["其他"];
        var haystack = (path + " " + method + " " + (op.summary || "") +
          " " + tags.join(" ")).toLowerCase();
        if (keyword && haystack.indexOf(keyword) === -1) return;
        tags.forEach(function (tag) {
          (groups[tag] = groups[tag] || []).push({ path: path, method: method, op: op });
        });
      });
    });

    var order = (spec.tags || []).map(function (t) { return t.name; });
    Object.keys(groups).forEach(function (tag) {
      if (order.indexOf(tag) === -1) order.push(tag);
    });

    var shown = 0;
    order.forEach(function (tag) {
      var items = groups[tag];
      if (!items) return;
      var section = el("section");
      section.appendChild(el("h2", null, tag));
      items.forEach(function (item) {
        shown += 1;
        section.appendChild(operationCard(item));
      });
      docs.appendChild(section);
    });
    if (!shown) docs.appendChild(el("p", "empty", "没有匹配的接口。"));
  }

  fetch(specUrl, { cache: "no-store" })
    .then(function (resp) { return resp.json(); })
    .then(function (data) {
      spec = data;
      if (!spec.components) spec.components = { schemas: {} };
      var badge = document.getElementById("spec-version");
      if (badge && spec.info && spec.info.version) badge.textContent = spec.info.version;
      render();
    })
    .catch(function (err) {
      docs.innerHTML = "";
      docs.appendChild(el("p", "err", "契约加载失败：" + err));
    });

  filter.addEventListener("input", function () {
    if (spec) render();
  });
})();
