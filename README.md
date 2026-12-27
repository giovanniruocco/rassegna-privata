# Rassegna Privata (iPhone)

Pagina singola privata ottimizzata per iPhone con le notizie più importanti del giorno in italiano, aggiornata automaticamente ogni **30 minuti** tramite GitHub Actions e pubblicata su **GitHub Pages** con cifratura **AES-256-GCM**.

## Come funziona la privacy
- Tutte le notizie (`docs/briefing.enc.json`) e la cache di fallback delle fonti (`data/state.enc.json`) vengono **cifrate in AES-256-GCM** (PBKDF2-HMAC-SHA256, 310.000 iterazioni) durante l'esecuzione di GitHub Actions prima di essere salvate nel repository.
- La chiave di accesso non è mai nel codice né nella cronologia Git: vive solo nei **GitHub Actions Secrets** (`BRIEFING_PASSPHRASE`).
- La pagina su iPhone decifra i contenuti **localmente nel browser** tramite Web Crypto API.

## Uso su iPhone
1. Apri `https://giovanniruocco.github.io/rassegna-privata/` in **Safari**.
2. Inserisci la tua chiave personale (puoi salvarla nel **Portachiavi iCloud** per sbloccare con **Face ID**, o spuntare *"Mantieni sbloccata su questo dispositivo"*).
3. Tocca **Condividi → Aggiungi alla schermata Home** per usarla a schermo intero come app.

## Cambiare password o attivare Gemini AI (opzionale)
1. Vai in **Settings → Secrets and variables → Actions** del repository.
2. Aggiorna `BRIEFING_PASSPHRASE` per cambiare la password personale (o aggiungi opzionalmente `GEMINI_API_KEY` per riassunti potenziati via Gemini API).
3. Vai nella scheda **Actions → Aggiorna Rassegna Privata → Run workflow** per applicare subito la modifica.
