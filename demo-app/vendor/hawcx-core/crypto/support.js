/**
 * Crypto capability helpers.
 */
export function isCryptoUnsupportedError(err) {
    const e = err;
    const name = (e?.name ?? "").toLowerCase();
    const message = (e?.message ?? "").toLowerCase();
    if (name === "notsupportederror")
        return true;
    if (message.includes("not supported"))
        return true;
    // Common failure surfaces for missing OKP/X25519/Ed25519 support.
    if (message.includes("crypto.subtle"))
        return true;
    if (message.includes("ed25519"))
        return true;
    if (message.includes("x25519"))
        return true;
    return false;
}
