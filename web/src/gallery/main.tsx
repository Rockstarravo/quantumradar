// The component gallery: every *.gallery.tsx under src/ui, in both themes
// side by side. Never part of the console's build (see build.test.ts).
import type { ComponentType } from "react";
import { createRoot } from "react-dom/client";
import { ToastProvider } from "../ui";
import "../ui/fonts/fonts.css";
import "../ui/tokens/tokens.css";
import "../ui/base.css";
import "./themes.css";
import "./gallery.css";

const entries = Object.entries(import.meta.glob<ComponentType>("../ui/**/*.gallery.tsx", { import: "default", eager: true })).map(
  ([path, Entry]) => ({ name: /([^/]+)\.gallery\.tsx$/.exec(path)?.[1] ?? path, Entry }),
);

const root = document.getElementById("root");
if (root)
  createRoot(root).render(
    <ToastProvider>
      <main>
        <h1>Component gallery</h1>
        {entries.map(({ name, Entry }) => (
          <article key={name} aria-label={name}>
            <h2>{name}</h2>
            <div className="themes">
              {["light", "dark"].map((theme) => (
                <div key={theme} className="theme" data-theme={theme}>
                  <Entry />
                </div>
              ))}
            </div>
          </article>
        ))}
      </main>
    </ToastProvider>,
  );
