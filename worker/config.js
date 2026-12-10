/*
 * Konfigurasi Worker. Di Cloudflare, nilai dibaca dari:
 * - wrangler.jsonc (variabel biasa)
 * - `wrangler secret put` / dashboard (nilai rahasia, contoh SUPERADMIN_PASSWORD)
 */
export function getConfig(env) {
  return {
    superadminUsername: String(env.SUPERADMIN_USERNAME || 'ELDHI'),
    superadminPassword: env.SUPERADMIN_PASSWORD ? String(env.SUPERADMIN_PASSWORD) : '',
    superadminName: String(env.SUPERADMIN_NAME || 'Muhammad Eldhi'),
    sessionHours: Math.max(1, Number(env.SESSION_HOURS) || 12),
    userDurationDays: 30
  };
}
