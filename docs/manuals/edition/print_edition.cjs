"use strict";
// Build the reading edition from the verified, self-contained HTML without
// opening the source listings or loading anything from outside the document.
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require("playwright");

function readingCopy(html, summary) {
  const chapter = html.indexOf('<section class="chapter" id="chapter-6">');
  const start = html.indexOf('<div class="tools">', chapter);
  const end = html.indexOf("<h3>Лицензия MIT</h3>", start);
  if (chapter < 0 || start <= chapter || end <= start || !html.includes("AuditLedger " + summary.version)) {
    throw Error("Проверьте версию и разметку шестой главы руководства.");
  }
  const intro = '<h3>Где найти исходники</h3>' +
    '<p>Откройте <code>AuditLedger-Guide.html</code> и выберите «Исходники». ' +
    'Введите часть пути в строке «Фильтр по пути», затем откройте нужный файл. ' +
    'Оттуда же можно сохранить манифест <code>source-manifest.sha256</code>.</p>' +
    '<p>В архиве <code>AuditLedger-Source-Snapshot.zip</code> сохранено файлов вместе с ресурсами — ' +
    summary.files + '. Полных текстовых листингов в HTML — ' + summary.listings + '.</p>';
  return (html.slice(0, start) + intro + html.slice(end))
    .replace(/<script>[\s\S]*?<\/script>/g, "")
    .replace(/href="#source-[^"]+"/g, 'href="#chapter-6"')
    .replace(/<a [^>]*href="data:[^>]+>([^<]+)<\/a>/g, (_, label) =>
      '<span>' + label.replace(/^Скачать /, "Скачать в HTML · ") + '</span>')
    .replace('<div class="version">', '<div class="version">В PDF приведены шесть глав с указателем исходников. Полные листинги и вложения доступны в <b>AuditLedger-Guide.html</b>.<br><br>');
}

async function main(directory) {
  const file = name => path.join(directory, name);
  const summary = JSON.parse(fs.readFileSync(file("build-summary.json"), "utf8"));
  const html = readingCopy(fs.readFileSync(file("manual.html"), "utf8"), summary);
  const options = { headless: true, args: ["--disable-background-networking"] };
  if (process.env.AUDITLEDGER_PRINT_BROWSER) {
    options.executablePath = process.env.AUDITLEDGER_PRINT_BROWSER;
  } else if (process.platform === "win32") {
    options.channel = "msedge";
  }
  const browser = await chromium.launch(options);
  try {
    const page = await browser.newPage({ javaScriptEnabled: false });
    await page.route("**/*", route => route.abort());
    await page.emulateMedia({ media: "print" });
    await page.setContent(html, { waitUntil: "load", timeout: 90000 });
    const figures = await page.evaluate(async () => {
      await document.fonts.ready;
      if (document.querySelectorAll(".chapter").length !== 6 || document.querySelector(".source")) {
        throw Error("Проверьте состав глав печатного издания.");
      }
      if ([...document.images].some(image => !image.complete || !image.naturalWidth)) {
        throw Error("Не удалось загрузить встроенную иллюстрацию.");
      }
      for (const anchor of document.querySelectorAll('a[href^="#"]')) {
        if (!document.getElementById(anchor.hash.slice(1))) throw Error("Не найдена ссылка " + anchor.hash);
      }
      return document.querySelectorAll("figure").length;
    });
    if (figures !== summary.figures) throw Error("Не совпадает количество иллюстраций.");
    await page.pdf({ path: file("AuditLedger-Guide.pdf"), format: "A4", printBackground: true,
      preferCSSPageSize: true, outline: true, tagged: true, timeout: 120000 });
    fs.copyFileSync(file("manual.html"), file("AuditLedger-Guide.html"));
    fs.copyFileSync(file("source-snapshot.zip"), file("AuditLedger-Source-Snapshot.zip"));
    for (const name of ["AuditLedger-Guide.html", "AuditLedger-Guide.pdf", "AuditLedger-Source-Snapshot.zip"]) {
      console.log(name, fs.statSync(file(name)).size);
    }
  } finally {
    await browser.close();
  }
}

if (require.main === module) {
  main(path.resolve(process.argv[2] || "docs/manual")).catch(error => {
    console.error(error);
    process.exitCode = 1;
  });
}
