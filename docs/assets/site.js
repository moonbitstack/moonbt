/* moonbt · Seed Archive — shared behaviour (no dependencies) */
(() => {
  "use strict";
  const root = document.documentElement;

  /* ---------- Day / Night: two-state only, initial state resolved from system ---------- */
  const modeButtons = Array.from(document.querySelectorAll(".mode-switch button[data-mode]"));
  const darkQuery = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  let manual = false;

  function applyMode(mode) {
    const next = mode === "dark" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    modeButtons.forEach((btn) => {
      const on = btn.dataset.mode === next;
      btn.classList.toggle("on", on);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }
  applyMode(root.getAttribute("data-theme") === "dark" ? "dark" : "light");
  modeButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      manual = true;
      applyMode(btn.dataset.mode);
    });
  });
  if (darkQuery && darkQuery.addEventListener) {
    darkQuery.addEventListener("change", (event) => {
      if (!manual) applyMode(event.matches ? "dark" : "light");
    });
  }

  /* images and links are objects on a desk, not draggable assets */
  document.addEventListener("dragstart", (event) => event.preventDefault());

  /* ---------- specimen tray: hover / focus / click reads on the brass plate ---------- */
  const trayCells = Array.from(document.querySelectorAll("#tray-cells .cell"));
  const trayCap = document.getElementById("tray-cap");
  const trayPlate = document.getElementById("tray-plate");
  if (trayCells.length && trayCap && trayPlate) {
    const DEFAULT_CAP = trayCap.textContent || "";
    let pinned = null;
    const showCap = (text) => {
      if (trayCap.textContent === text) return;
      trayCap.textContent = text;
      trayPlate.classList.remove("pop");
      void trayPlate.offsetWidth;
      trayPlate.classList.add("pop");
    };
    const restore = () => showCap(pinned === null ? DEFAULT_CAP : trayCells[pinned].dataset.cap);
    trayCells.forEach((cell, index) => {
      cell.addEventListener("mouseenter", () => showCap(cell.dataset.cap));
      cell.addEventListener("focus", () => showCap(cell.dataset.cap));
      cell.addEventListener("mouseleave", restore);
      cell.addEventListener("blur", restore);
      cell.addEventListener("click", () => {
        if (pinned === index) {
          pinned = null;
          cell.classList.remove("on");
          showCap(DEFAULT_CAP);
        } else {
          if (pinned !== null) trayCells[pinned].classList.remove("on");
          pinned = index;
          cell.classList.add("on");
          showCap(cell.dataset.cap);
        }
      });
    });
  }

  /* ---------- index cards: flip in 3D; links inside the back face stay links ---------- */
  document.querySelectorAll(".icard").forEach((card) => {
    const flip = () => {
      const on = card.classList.toggle("flipped");
      card.setAttribute("aria-pressed", on ? "true" : "false");
    };
    card.addEventListener("click", (event) => {
      if (event.target.closest("a")) return;
      flip();
    });
    card.addEventListener("keydown", (event) => {
      if (event.target.closest("a")) return;
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        flip();
      }
    });
  });

  /* ---------- reveal on scroll ---------- */
  const revealEls = document.querySelectorAll(".rv");
  if (revealEls.length) {
    if ("IntersectionObserver" in window) {
      const io = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              entry.target.classList.add("in");
              io.unobserve(entry.target);
            }
          });
        },
        { threshold: 0.1, rootMargin: "0px 0px -6% 0px" }
      );
      revealEls.forEach((el) => io.observe(el));
    } else {
      revealEls.forEach((el) => el.classList.add("in"));
    }
  }

  /* ---------- brass ruler slider ---------- */
  const slider = document.getElementById("slider");
  if (slider) {
    let ticking = false;
    const sync = () => {
      ticking = false;
      const max = root.scrollHeight - window.innerHeight;
      const p = max > 0 ? Math.min(1, Math.max(0, window.scrollY / max)) : 0;
      const rail = slider.parentElement;
      const travel = Math.max(0, (rail ? rail.clientHeight : window.innerHeight - 78) - slider.offsetHeight);
      slider.style.transform = "translateY(" + (p * travel) + "px)";
    };
    window.addEventListener(
      "scroll",
      () => {
        if (!ticking) {
          ticking = true;
          window.requestAnimationFrame(sync);
        }
      },
      { passive: true }
    );
    window.addEventListener("resize", sync);
    sync();
  }

  /* ---------- smooth anchors ---------- */
  document.querySelectorAll('a[href^="#"]').forEach((a) => {
    a.addEventListener("click", (event) => {
      const id = a.getAttribute("href").slice(1);
      const target = document.getElementById(id);
      if (!target) return;
      event.preventDefault();
      target.scrollIntoView({
        behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth",
        block: "start",
      });
    });
  });
})();
