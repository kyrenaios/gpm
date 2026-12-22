// SPDX-FileCopyrightText: 2026 Zexin Yuan <gpm@yzx9.xyz>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import enCommon from "@/locales/en/common.json";
import { invoke } from "@tauri-apps/api/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  currentLocale,
  DEFAULT_LOCALE,
  i18n,
  isSupportedLocale,
  loadBundle,
  normalizeSupported,
  reconcileLocaleFromBackend,
  resolveBootLocale,
  setLocale,
  SUPPORTED_LOCALES,
} from "./index";

type LocaleGlobals = { __GPM_LOCALE__?: string };
function setInjectedLocale(value: string | undefined): void {
  const g = globalThis as LocaleGlobals;
  if (value === undefined) {
    delete g.__GPM_LOCALE__;
  } else {
    g.__GPM_LOCALE__ = value;
  }
}

describe("normalizeSupported", () => {
  it("collapses Simplified Chinese variants to zh-CN", () => {
    expect(normalizeSupported("zh")).toBe("zh-CN");
    expect(normalizeSupported("zh-CN")).toBe("zh-CN");
    expect(normalizeSupported("zh-Hans-CN")).toBe("zh-CN");
    expect(normalizeSupported("zh-SG")).toBe("zh-CN");
    expect(normalizeSupported("zh-Hans-HK")).toBe("zh-CN");
  });

  it("collapses Traditional Chinese variants to zh-TW", () => {
    expect(normalizeSupported("zh-TW")).toBe("zh-TW");
    expect(normalizeSupported("zh_TW")).toBe("zh-TW");
    expect(normalizeSupported("zh-Hant")).toBe("zh-TW");
    expect(normalizeSupported("zh-Hant-TW")).toBe("zh-TW");
    expect(normalizeSupported("zh-HK")).toBe("zh-TW");
    expect(normalizeSupported("zh-MO")).toBe("zh-TW");
  });

  it("collapses English variants to en", () => {
    expect(normalizeSupported("en")).toBe("en");
    expect(normalizeSupported("en-US")).toBe("en");
    expect(normalizeSupported("EN-gb")).toBe("en");
  });

  it("falls back to the default for unsupported / missing / empty", () => {
    expect(normalizeSupported("fr-FR")).toBe(DEFAULT_LOCALE);
    expect(normalizeSupported(undefined)).toBe(DEFAULT_LOCALE);
    expect(normalizeSupported(null)).toBe(DEFAULT_LOCALE);
    expect(normalizeSupported("")).toBe(DEFAULT_LOCALE);
  });
});

describe("isSupportedLocale", () => {
  it("accepts only the shipped locales", () => {
    expect(isSupportedLocale("en")).toBe(true);
    expect(isSupportedLocale("zh-CN")).toBe(true);
    expect(isSupportedLocale("zh-TW")).toBe(true);
    expect(isSupportedLocale("zh-HK")).toBe(false);
    expect(isSupportedLocale("fr")).toBe(false);
  });
});

describe("resolveBootLocale", () => {
  beforeEach(() => setInjectedLocale(undefined));

  it("uses the backend-injected value when present", () => {
    setInjectedLocale("zh-CN");
    expect(resolveBootLocale()).toBe("zh-CN");
  });

  it("normalizes a non-canonical injected tag", () => {
    setInjectedLocale("zh-Hans-CN");
    expect(resolveBootLocale()).toBe("zh-CN");
  });

  it("falls back to the default when nothing is injected (NOT navigator.language)", () => {
    setInjectedLocale(undefined);
    expect(resolveBootLocale()).toBe(DEFAULT_LOCALE);
  });

  it("treats an unsupported injected value as no signal", () => {
    setInjectedLocale("fr");
    expect(resolveBootLocale()).toBe(DEFAULT_LOCALE);
  });
});

describe("reconcileLocaleFromBackend", () => {
  beforeEach(() => {
    vi.mocked(invoke).mockReset();
    i18n.global.locale.value = DEFAULT_LOCALE;
  });

  it("switches when the backend resolves a different locale", async () => {
    vi.mocked(invoke).mockResolvedValue("zh-CN" as unknown as Awaited<ReturnType<typeof invoke>>);
    await reconcileLocaleFromBackend();
    expect(currentLocale()).toBe("zh-CN");
  });

  it("is a no-op when the backend matches the boot locale", async () => {
    vi.mocked(invoke).mockResolvedValue("en" as unknown as Awaited<ReturnType<typeof invoke>>);
    await reconcileLocaleFromBackend();
    expect(currentLocale()).toBe("en");
  });

  it("keeps the boot locale when the IPC fails", async () => {
    vi.mocked(invoke).mockRejectedValue(new Error("no backend"));
    await reconcileLocaleFromBackend();
    expect(currentLocale()).toBe(DEFAULT_LOCALE);
  });
});

describe("setLocale", () => {
  beforeEach(() => {
    i18n.global.locale.value = DEFAULT_LOCALE;
  });

  it("changes the active locale and mirrors it to <html lang>", async () => {
    await setLocale("zh-CN");
    expect(currentLocale()).toBe("zh-CN");
    expect(document.documentElement.lang).toBe("zh-CN");
  });

  it("reloads the previously-loaded page namespaces for the new locale", async () => {
    // Reset to a known state: en has only the inlined `common`; zh-CN is empty.
    i18n.global.setLocaleMessage("en", { common: enCommon });
    i18n.global.setLocaleMessage("zh-CN", {});
    i18n.global.locale.value = "zh-CN";
    // Simulate the user having visited the entry list (zh-CN `entries` loaded).
    i18n.global.mergeLocaleMessage("zh-CN", { entries: { createSecret: "x" } });
    const mergeSpy = vi.spyOn(i18n.global, "mergeLocaleMessage");

    await setLocale("en");

    // The switch copies the previous locale's loaded namespaces into the new
    // one — `entries` was loaded for zh-CN, so it must load for en too. This is
    // the path that translates the visible page in place on a locale switch; a
    // regression would silently leave the page in the old language.
    expect(mergeSpy).toHaveBeenCalledWith(
      "en",
      expect.objectContaining({ entries: expect.any(Object) }),
    );
    mergeSpy.mockRestore();
  });
});

describe("locale bundles", () => {
  // Raw JSON: the i18n plugin precompiles a plain import, hiding placeholders.
  const raw = import.meta.glob<string>("../locales/*/*.json", {
    query: "?raw",
    import: "default",
    eager: true,
  });
  /** Flatten a bundle to `path → sorted placeholder names`. */
  function placeholders(text: string): Record<string, string[]> {
    const out: Record<string, string[]> = {};
    const walk = (node: unknown, path: string): void => {
      if (typeof node === "string") {
        out[path] = [...new Set([...node.matchAll(/\{(\w+)\}/g)].map((m) => m[1]))].sort();
      } else {
        for (const [k, v] of Object.entries(node as object)) walk(v, path ? `${path}.${k}` : k);
      }
    };
    walk(JSON.parse(text), "");
    return out;
  }
  const english = Object.keys(raw).filter((p) => p.includes("/en/"));

  it.each(SUPPORTED_LOCALES.filter((l) => l !== "en"))(
    "%s has every English key and no unknown placeholder",
    (locale) => {
      expect(english.length).toBeGreaterThan(0);
      for (const path of english) {
        const source = placeholders(raw[path]);
        const translated = placeholders(raw[path.replace("/en/", `/${locale}/`)] ?? "{}");
        expect(Object.keys(translated).sort(), path).toEqual(Object.keys(source).sort());
        for (const [key, names] of Object.entries(translated)) {
          expect(source[key], `${path} ${key}`).toEqual(expect.arrayContaining(names));
        }
      }
    },
  );
});

describe("loadBundle", () => {
  it("does not throw on a missing bundle (fallbackLocale covers it)", async () => {
    await expect(loadBundle("zh-CN", "no-such-page")).resolves.toBeUndefined();
  });

  it("skips re-importing a namespace already loaded for that locale", async () => {
    // `en/common` is inlined in createI18n, so it's already present — dedup
    // (presence-based) must short-circuit and never touch mergeLocaleMessage.
    const mergeSpy = vi.spyOn(i18n.global, "mergeLocaleMessage");
    mergeSpy.mockClear();
    await loadBundle("en", "common");
    expect(mergeSpy).not.toHaveBeenCalled();
    mergeSpy.mockRestore();
  });
});
