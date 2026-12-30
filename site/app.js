(function () {
  "use strict";

  // Phones and unrecognised platforms keep the link to the full list.
  var RELEASES = "https://github.com/tinymins/varco/releases/latest/download/";
  var BUILDS = {
    windows: {
      name: "Windows", row: "windows",
      x64: { file: "varco-windows-x64.exe", label: "x64" },
      x86: { file: "varco-windows-x86.exe", label: "x86（32 位）" },
      arm64: { file: "varco-windows-arm64.exe", label: "ARM64" }
    },
    macos: {
      name: "macOS", row: "macos",
      x64: { file: "varco-macos-x64.zip", label: "Intel" },
      arm64: { file: "varco-macos-arm64.zip", label: "Apple 芯片" }
    },
    linux: {
      name: "Linux", row: "linux",
      x64: { file: "varco-linux-gui-x64", label: "x64" },
      arm64: { file: "varco-linux-gui-arm64", label: "ARM64" }
    }
  };

  function detectOs() {
    var text = (navigator.userAgent + " " + (navigator.platform || "")).toLowerCase();
    if (/android|iphone|ipad|ipod/.test(text)) return null;
    // iPadOS asks for desktop sites and calls itself a Mac; only touch gives it away.
    if (text.indexOf("mac") !== -1 && navigator.maxTouchPoints > 1) return null;
    if (text.indexOf("windows") !== -1 || text.indexOf("win32") !== -1) return "windows";
    if (text.indexOf("mac") !== -1) return "macos";
    if (text.indexOf("linux") !== -1) return "linux";
    return null;
  }

  function guessArch(os) {
    var text = (navigator.userAgent + " " + (navigator.platform || "")).toLowerCase();
    if (/aarch64|arm64/.test(text)) return "arm64";
    // navigator.platform can be Win32 even on a 64-bit system.
    if (os === "windows" && !/win64|wow64|x64|x86_64|amd64/.test(text)) return "x86";
    return "x64";
  }

  function applyBuild(os, arch) {
    var build = BUILDS[os];
    var target = build[arch];
    var link = document.querySelector("[data-direct-download]");
    link.href = RELEASES + target.file;
    link.textContent = "下载 " + build.name + " 版（" + target.label + "）";
  }

  var tabs = document.querySelector(".tabs");
  var buttons = tabs.querySelectorAll("button");
  function selectTab(selected) {
    for (var i = 0; i < buttons.length; i++) {
      var button = buttons[i];
      var active = button === selected;
      button.setAttribute("aria-selected", String(active));
      button.tabIndex = active ? 0 : -1;
      document.getElementById(button.getAttribute("aria-controls")).hidden = !active;
    }
  }

  tabs.hidden = false;
  selectTab(buttons[0]);
  tabs.addEventListener("click", function (event) {
    if (event.target.tagName === "BUTTON") selectTab(event.target);
  });
  tabs.addEventListener("keydown", function (event) {
    var index = Array.prototype.indexOf.call(buttons, event.target);
    if (event.key === "ArrowLeft") index = (index + buttons.length - 1) % buttons.length;
    else if (event.key === "ArrowRight") index = (index + 1) % buttons.length;
    else if (event.key === "Home") index = 0;
    else if (event.key === "End") index = buttons.length - 1;
    else return;
    event.preventDefault();
    selectTab(buttons[index]);
    buttons[index].focus();
  });

  var os = detectOs();
  if (os) {
    var row = document.querySelector('.dl-row[data-os="' + BUILDS[os].row + '"]');
    if (row) row.classList.add("current");
    // Both generations of Mac can report Intel. Leave the choice to the user.
    if (os === "macos") {
      var apple = document.querySelector("[data-direct-download]");
      var intel = document.querySelector("[data-intel-download]");
      apple.textContent = "下载 Apple 芯片版";
      apple.href = RELEASES + BUILDS.macos.arm64.file;
      intel.href = RELEASES + BUILDS.macos.x64.file;
      intel.hidden = false;
      document.querySelector("[data-source]").hidden = true;
      return;
    }
    applyBuild(os, guessArch(os));
    // Chromium hides the real architecture from the user agent but will tell if asked.
    var hints = navigator.userAgentData;
    if (hints && hints.getHighEntropyValues) {
      hints.getHighEntropyValues(["architecture", "bitness", "wow64"]).then(function (values) {
        if (values.architecture === "arm") applyBuild(os, "arm64");
        else if (values.architecture === "x86") {
          if (os !== "windows" || values.bitness === "64" || values.wow64) applyBuild(os, "x64");
          else if (values.bitness === "32") applyBuild(os, "x86");
        }
      }).catch(function () {});
    }
  }
})();
