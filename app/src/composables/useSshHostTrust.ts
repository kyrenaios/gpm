// SPDX-FileCopyrightText: 2026 Zexin Yuan <gpm@yzx9.xyz>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { probeSshHost } from "@/api";
import { useI18n } from "vue-i18n";
import { useDialog } from "./useDialog";

/**
 * Ask the user to vouch for an SSH server. gpm refuses to log in to a server
 * whose host key was not confirmed, so every flow that introduces an SSH remote
 * (or re-checks one) goes through here.
 */
export function useSshHostTrust() {
  const { dialog } = useDialog();
  const { t } = useI18n();

  /**
   * Fetch the server's host key and have the user confirm it. Resolves to the
   * key, or `null` when the user declines. `trusted` is the key confirmed
   * earlier: an identical key needs no question, a different one gets a warning.
   * Rejects when the server cannot be reached.
   */
  async function confirmSshHost(repoUrl: string, trusted?: string | null): Promise<string | null> {
    const key = await probeSshHost(repoUrl);
    if (key === trusted) return key;
    const [algorithm, fingerprint] = key.split(" ");
    const confirmed = await dialog.confirm({
      title: trusted ? t("common.sshHost.changedTitle") : t("common.sshHost.newTitle"),
      message: trusted
        ? t("common.sshHost.changedMessage", { algorithm, fingerprint, trusted })
        : t("common.sshHost.newMessage", { algorithm, fingerprint }),
      confirmLabel: t("common.sshHost.trust"),
      danger: Boolean(trusted),
    });
    return confirmed ? key : null;
  }

  return { confirmSshHost };
}
