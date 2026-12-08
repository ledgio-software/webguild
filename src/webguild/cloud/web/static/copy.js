/* One-click copy for fix snippets.
 *
 * Adds a "Copy" button to every <pre><code> block, and makes every inline
 * <code class="copy"> chip copyable. No inline handlers, so it works under the
 * strict Content-Security-Policy (the <script> tag carries the page nonce).
 */
(function () {
  "use strict";

  function fallbackCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "absolute";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
    } catch (e) {
      /* nothing more we can do */
    }
    document.body.removeChild(ta);
  }

  function copyText(text, done) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () {
        fallbackCopy(text);
        done();
      });
    } else {
      fallbackCopy(text);
      done();
    }
  }

  function flashButton(btn) {
    var original = btn.textContent;
    btn.textContent = "Copied";
    btn.classList.add("copied");
    setTimeout(function () {
      btn.textContent = original;
      btn.classList.remove("copied");
    }, 1200);
  }

  function flashChip(chip) {
    chip.classList.add("copied");
    setTimeout(function () {
      chip.classList.remove("copied");
    }, 1200);
  }

  function addBlockButtons() {
    document.querySelectorAll("pre > code").forEach(function (code) {
      var pre = code.parentNode;
      if (pre.querySelector(".copy-btn")) {
        return;
      }
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "copy-btn secondary outline";
      btn.textContent = "Copy";
      btn.setAttribute("aria-label", "Copy to clipboard");
      btn.addEventListener("click", function () {
        copyText(code.textContent, function () {
          flashButton(btn);
        });
      });
      pre.classList.add("has-copy");
      pre.appendChild(btn);
    });
  }

  function addChipHandlers() {
    document.querySelectorAll("code.copy").forEach(function (chip) {
      if (chip.dataset.copyReady) {
        return;
      }
      chip.dataset.copyReady = "1";
      var copy = function () {
        copyText(chip.textContent, function () {
          flashChip(chip);
        });
      };
      chip.addEventListener("click", copy);
      chip.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          copy();
        }
      });
    });
  }

  function init() {
    addBlockButtons();
    addChipHandlers();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
