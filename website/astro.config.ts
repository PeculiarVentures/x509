import fs from "node:fs";
import { defineConfig } from "astro/config";
import starlight from "@astrojs/starlight";
import starlightLinksValidator from "starlight-links-validator";
import starlightSidebarTopics from "starlight-sidebar-topics";
import { createStarlightTypeDocPlugin } from "starlight-typedoc";
import packageJSON from "../package.json" with { type: "json" };
import runnableExamples from "./plugins/runnable-examples";

const site = "https://peculiarventures.github.io";
// GitHub Pages project site: every hard-coded absolute link starts with this base.
const base = "/x509";

const [typeDoc, typeDocSidebarGroup] = createStarlightTypeDocPlugin();

// Examples moved from /docs/examples/ to /examples/; keeps the old links working.
// Astro puts the base in front of redirect sources, but not destinations.
const exampleRedirects = Object.fromEntries(
  fs
    .globSync("**/*.{md,mdx}", { cwd: new URL("./src/content/docs/examples", import.meta.url) })
    .map((file) => file.replace(/\.mdx?$/, "").replace(/(^|\/)index$/, ""))
    .map((page) => [`/docs/examples/${page}`.replace(/\/$/, ""), `${base}/examples/${page}${page ? "/" : ""}`]),
);

export default defineConfig({
  site,
  base,
  redirects: exampleRedirects,
  vite: {
    plugins: [runnableExamples()],
  },
  integrations: [
    starlight({
      title: "@peculiar/x509",
      description: packageJSON.description,
      // Starlight puts the base in front of the favicon path.
      favicon: "/img/favicon.ico",
      logo: {
        light: "./public/img/logo_light.svg",
        dark: "./public/img/logo.svg",
        alt: "@peculiar/x509",
        replacesTitle: true,
      },
      social: [{ icon: "github", label: "GitHub", href: "https://github.com/PeculiarVentures/x509" }],
      customCss: ["./src/styles/custom.css"],
      components: {
        PageFrame: "./src/components/PageFrame.astro",
        // Topic links live in the header (SocialIcons), so the sidebar skips the plugin's topic list.
        Sidebar: "@astrojs/starlight/components/Sidebar.astro",
        SiteTitle: "./src/components/SiteTitle.astro",
        SocialIcons: "./src/components/SocialIcons.astro",
        ThemeSelect: "./src/components/ThemeSelect.astro",
      },
      expressiveCode: { themes: ["one-dark-pro", "one-light"] },
      head: [
        { tag: "meta", attrs: { property: "og:image", content: `${site}${base}/img/card.png` } },
        { tag: "meta", attrs: { name: "twitter:card", content: "summary_large_image" } },
      ],
      plugins: [
        starlightLinksValidator(),
        // Before typeDoc, which fills typeDocSidebarGroup in the sidebar this plugin writes.
        // The plugin puts the base in front of topic links.
        starlightSidebarTopics(
          [
            {
              label: "Documentation",
              link: "/docs/installation/",
              items: [{ label: "Getting started", items: ["docs/installation", { label: "API overview", slug: "docs/api/readme" }] }, typeDocSidebarGroup],
            },
            {
              label: "Examples",
              link: "/examples/",
              items: [
                "examples",
                { label: "Certificates", items: [{ autogenerate: { directory: "examples/certificates" } }] },
                { label: "Certificate requests", items: [{ autogenerate: { directory: "examples/requests" } }] },
                { label: "Revocation", items: [{ autogenerate: { directory: "examples/revocation" } }] },
                { label: "Chains and bundles", items: [{ autogenerate: { directory: "examples/chains" } }] },
              ],
            },
          ],
          // The splash home page has no sidebar.
          { exclude: ["/"] },
        ),
        typeDoc({
          entryPoints: ["../src/index.ts"],
          tsconfig: "../tsconfig.json",
          output: "docs/api",
          sidebar: { label: "API", collapsed: false },
          typeDoc: {
            skipErrorChecking: true,
            disableSources: true,
          },
        }),
      ],
    }),
  ],
});
