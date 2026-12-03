<?php

/*
 * Copyright (C) 2026 Convergent Cloud Computing
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Kashef;

/**
 * Texts of the plugin page in English, French, German, Spanish and Italian, chosen from the GUI language
 * (System > Settings > General). Kept in the plugin: a third-party plugin's strings are not in the OPNsense
 * translation catalogue.
 */
class Texts
{
    public const LANGS = ['en' => 0, 'fr' => 1, 'de' => 2, 'es' => 3, 'it' => 4];
    public const T = [
        'version' => ['Plugin version:',
            'Version du greffon :',
            'Plugin-Version:',
            'Versión del complemento:',
            'Versione del plugin:'],
        'intro' => ['Kashef prepares a copy of this configuration with every secret removed (password hashes, ' .
            'pre-shared and private keys, API keys, OTP seeds, RADIUS, LDAP, SNMP and dynamic DNS secrets). ' .
            'Nothing is sent until you have read the copy below and confirmed.',
            'Kashef prépare une copie de cette configuration dont tous les secrets sont retirés (empreintes de ' .
                'mots de passe, clés pré-partagées et privées, clés d\'API, graines OTP, secrets RADIUS, ' .
                'LDAP, SNMP et DNS dynamique). Rien n\'est envoyé avant que vous ayez relu la copie ' .
                'ci-dessous et confirmé.',
            'Kashef erstellt eine Kopie dieser Konfiguration, aus der alle Geheimnisse entfernt sind ' .
                '(Passwort-Hashes, Pre-Shared- und private Schlüssel, API-Schlüssel, OTP-Seeds, RADIUS-, ' .
                'LDAP-, SNMP- und DynDNS-Geheimnisse). Nichts wird gesendet, bevor Sie die Kopie unten ' .
                'gelesen und bestätigt haben.',
            'Kashef prepara una copia de esta configuración sin ningún secreto (hashes de contraseñas, claves ' .
                'precompartidas y privadas, claves de API, semillas OTP, secretos RADIUS, LDAP, SNMP y DNS ' .
                'dinámico). No se envía nada hasta que haya leído la copia de abajo y lo haya confirmado.',
            'Kashef prepara una copia di questa configurazione priva di ogni segreto (hash delle password, ' .
                'chiavi precondivise e private, chiavi API, seed OTP, segreti RADIUS, LDAP, SNMP e DNS ' .
                'dinamico). Nulla viene inviato finché non avete letto la copia qui sotto e confermato.'],
        'prepare' => ['Prepare the copy',
            'Préparer la copie',
            'Kopie vorbereiten',
            'Preparar la copia',
            'Prepara la copia'],
        'delete' => ['Delete the report',
            'Supprimer le rapport',
            'Bericht löschen',
            'Eliminar el informe',
            'Elimina il report'],
        'reports' => ['Reports',
            'Rapports',
            'Berichte',
            'Informes',
            'Report'],
        'no_reports' => ['No report yet: prepare a copy and send it.',
            'Aucun rapport pour l\'instant : préparez une copie et envoyez-la.',
            'Noch kein Bericht: Bereiten Sie eine Kopie vor und senden Sie sie.',
            'Aún no hay ningún informe: prepare una copia y envíela.',
            'Ancora nessun report: preparate una copia e inviatela.'],
        'col_sent' => ['Sent',
            'Envoyé le',
            'Gesendet',
            'Enviado',
            'Inviato'],
        'col_status' => ['Status',
            'État',
            'Status',
            'Estado',
            'Stato'],
        'delete_confirm' => ['Delete the report {id} from this firewall and from the Kashef server?',
            'Supprimer le rapport {id} de ce pare-feu et du serveur Kashef ?',
            'Den Bericht {id} von dieser Firewall und vom Kashef-Server löschen?',
            '¿Eliminar el informe {id} de este cortafuegos y del servidor Kashef?',
            'Eliminare il report {id} da questo firewall e dal server Kashef?'],
        'an_queued' => ['queued',
            'en attente',
            'in Warteschlange',
            'en cola',
            'in coda'],
        'an_running' => ['running',
            'en cours',
            'läuft',
            'en curso',
            'in corso'],
        'an_done' => ['done',
            'terminé',
            'fertig',
            'terminado',
            'completato'],
        'an_failed' => ['failed',
            'échec',
            'fehlgeschlagen',
            'fallido',
            'non riuscito'],
        'sha' => ['SHA-256 of the copy',
            'SHA-256 de la copie',
            'SHA-256 der Kopie',
            'SHA-256 de la copia',
            'SHA-256 della copia'],
        'bytes' => ['bytes',
            'octets',
            'Bytes',
            'bytes',
            'byte'],
        'removed' => ['Removed or replaced',
            'Retiré ou remplacé',
            'Entfernt oder ersetzt',
            'Eliminado o sustituido',
            'Rimosso o sostituito'],
        'reviewed' => ['I have reviewed this copy; send exactly this to the Kashef server.',
            'J\'ai relu cette copie ; envoyer exactement celle-ci au serveur Kashef.',
            'Ich habe diese Kopie geprüft; genau diese an den Kashef-Server senden.',
            'He revisado esta copia; enviar exactamente esta al servidor Kashef.',
            'Ho verificato questa copia; inviare esattamente questa al server Kashef.'],
        'send' => ['Send to Kashef',
            'Envoyer à Kashef',
            'An Kashef senden',
            'Enviar a Kashef',
            'Invia a Kashef'],
        'analysis' => ['Analysis',
            'Analyse',
            'Analyse',
            'Análisis',
            'Analisi'],
        'score' => ['Score',
            'Note',
            'Bewertung',
            'Puntuación',
            'Punteggio'],
        'urgent' => ['urgent finding open',
            'constat urgent ouvert',
            'dringender Befund offen',
            'hallazgo urgente abierto',
            'rilievo urgente aperto'],
        'download' => ['Download the report',
            'Télécharger le rapport',
            'Bericht herunterladen',
            'Descargar el informe',
            'Scarica il report'],
        'deleted' => ['Deleted from the Kashef server and from this firewall.',
            'Supprimé du serveur Kashef et de ce pare-feu.',
            'Vom Kashef-Server und von dieser Firewall gelöscht.',
            'Eliminado del servidor Kashef y de este cortafuegos.',
            'Eliminato dal server Kashef e da questo firewall.'],
        'save' => ['Save',
            'Enregistrer',
            'Speichern',
            'Guardar',
            'Salva'],
        'key_title' => ['API key',
            'Clé d\'API',
            'API-Schlüssel',
            'Clave de API',
            'Chiave API'],
        'key_ok' => ['An API key is configured.',
            'Une clé d\'API est configurée.',
            'Ein API-Schlüssel ist eingerichtet.',
            'Hay una clave de API configurada.',
            'Una chiave API è configurata.'],
        'key_none' => ['This firewall has no Kashef API key yet. Request a free one here: Kashef sends a ' .
            'confirmation link to the e-mail address below; once you have clicked it, the Kashef ' .
            'administrator approves the request by hand, and this page then saves the key by itself. The key ' .
            'never appears on screen or in an e-mail.',
            'Ce pare-feu n\'a pas encore de clé d\'API Kashef. Demandez-en une gratuitement ici : Kashef ' .
                'envoie un lien de confirmation à l\'adresse ci-dessous ; une fois ce lien cliqué, ' .
                'l\'administrateur de Kashef approuve la demande à la main, puis cette page enregistre la ' .
                'clé d\'elle-même. La clé n\'apparaît jamais à l\'écran ni dans un courriel.',
            'Diese Firewall hat noch keinen Kashef-API-Schlüssel. Fordern Sie hier kostenlos einen an: Kashef ' .
                'sendet einen Bestätigungslink an die unten stehende E-Mail-Adresse; nachdem Sie ihn ' .
                'angeklickt haben, genehmigt der Kashef-Administrator die Anfrage von Hand, und diese Seite ' .
                'speichert den Schlüssel anschließend selbst. Der Schlüssel erscheint nie auf dem Bildschirm ' .
                'oder in einer E-Mail.',
            'Este cortafuegos aún no tiene clave de API de Kashef. Solicite una gratuita aquí: Kashef envía un ' .
                'enlace de confirmación a la dirección de correo de abajo; una vez que haga clic en él, el ' .
                'administrador de Kashef aprueba la solicitud a mano y esta página guarda luego la clave por ' .
                'sí sola. La clave nunca aparece en pantalla ni en un correo.',
            'Questo firewall non ha ancora una chiave API di Kashef. Richiedetene una gratuita qui: Kashef ' .
                'invia un link di conferma all\'indirizzo e-mail qui sotto; dopo che lo avrete aperto, ' .
                'l\'amministratore di Kashef approva la richiesta a mano e questa pagina salva poi la chiave ' .
                'da sola. La chiave non compare mai sullo schermo né in un\'e-mail.'],
        'email' => ['E-mail address',
            'Adresse électronique',
            'E-Mail-Adresse',
            'Dirección de correo',
            'Indirizzo e-mail'],
        'email_help' => ['Prefilled with the e-mail address of the firewall administrator, when one is set.',
            'Préremplie avec l\'adresse de l\'administrateur du pare-feu, si elle est renseignée.',
            'Vorausgefüllt mit der E-Mail-Adresse des Firewall-Administrators, sofern hinterlegt.',
            'Rellenada con la dirección del administrador del cortafuegos, si está definida.',
            'Precompilato con l\'indirizzo dell\'amministratore del firewall, se impostato.'],
        'name' => ['Your name',
            'Votre nom',
            'Ihr Name',
            'Su nombre',
            'Il vostro nome'],
        'org' => ['Organisation (optional)',
            'Organisation (facultatif)',
            'Organisation (optional)',
            'Organización (opcional)',
            'Organizzazione (facoltativa)'],
        'consent' => ['I agree that Kashef keeps this address, name and organisation to manage the key.',
            'J\'accepte que Kashef conserve cette adresse, ce nom et cette organisation pour gérer la clé.',
            'Ich bin einverstanden, dass Kashef diese Adresse, diesen Namen und diese Organisation zur ' .
                'Verwaltung des Schlüssels speichert.',
            'Acepto que Kashef conserve esta dirección, este nombre y esta organización para gestionar la clave.',
            'Accetto che Kashef conservi questo indirizzo, questo nome e questa organizzazione per gestire la chiave.'],
        'privacy' => ['Privacy notice',
            'Politique de confidentialité',
            'Datenschutzhinweis',
            'Política de privacidad',
            'Informativa sulla privacy'],
        'request' => ['Request a key',
            'Demander une clé',
            'Schlüssel anfordern',
            'Solicitar una clave',
            'Richiedi una chiave'],
        'check' => ['Check the request',
            'Vérifier la demande',
            'Anfrage prüfen',
            'Comprobar la solicitud',
            'Verifica la richiesta'],
        'requested' => ['Request sent. Open the e-mail from Kashef and click the confirmation link (valid {h} ' .
            'hours). Once the request is approved, the key is saved here automatically; this page checks ' .
            'every minute while it is open.',
            'Demande envoyée. Ouvrez le courriel de Kashef et cliquez sur le lien de confirmation (valable {h} ' .
                'heures). Une fois la demande approuvée, la clé est enregistrée ici automatiquement ; cette ' .
                'page vérifie chaque minute tant qu\'elle est ouverte.',
            'Anfrage gesendet. Öffnen Sie die E-Mail von Kashef und klicken Sie auf den Bestätigungslink ' .
                '(gültig {h} Stunden). Sobald die Anfrage genehmigt ist, wird der Schlüssel hier automatisch ' .
                'gespeichert; diese Seite prüft jede Minute, solange sie geöffnet ist.',
            'Solicitud enviada. Abra el correo de Kashef y haga clic en el enlace de confirmación (válido {h} ' .
                'horas). Una vez aprobada la solicitud, la clave se guarda aquí automáticamente; esta página ' .
                'lo comprueba cada minuto mientras está abierta.',
            'Richiesta inviata. Aprite l\'e-mail di Kashef e fate clic sul link di conferma (valido {h} ore). ' .
                'Una volta approvata la richiesta, la chiave viene salvata qui automaticamente; questa ' .
                'pagina controlla ogni minuto finché è aperta.'],
        'st_unverified' => ['waiting for your confirmation (link in the e-mail)',
            'en attente de votre confirmation (lien dans le courriel)',
            'wartet auf Ihre Bestätigung (Link in der E-Mail)',
            'a la espera de su confirmación (enlace en el correo)',
            'in attesa della vostra conferma (link nell\'e-mail)'],
        'st_pending' => ['confirmed, waiting for the administrator\'s approval',
            'confirmée, en attente de l\'approbation de l\'administrateur',
            'bestätigt, wartet auf die Genehmigung durch den Administrator',
            'confirmada, a la espera de la aprobación del administrador',
            'confermata, in attesa dell\'approvazione dell\'amministratore'],
        'st_issued' => ['key received and saved in the settings',
            'clé reçue et enregistrée dans les réglages',
            'Schlüssel empfangen und in den Einstellungen gespeichert',
            'clave recibida y guardada en los ajustes',
            'chiave ricevuta e salvata nelle impostazioni'],
        'st_rejected' => ['request rejected',
            'demande refusée',
            'Anfrage abgelehnt',
            'solicitud rechazada',
            'richiesta rifiutata'],
        'st_expired' => ['confirmation link expired: request a key again',
            'lien de confirmation expiré : redemandez une clé',
            'Bestätigungslink abgelaufen: Fordern Sie erneut einen Schlüssel an',
            'enlace de confirmación caducado: solicite de nuevo una clave',
            'link di conferma scaduto: richiedete di nuovo una chiave'],
        'st_claimed' => ['key already collected',
            'clé déjà récupérée',
            'Schlüssel bereits abgeholt',
            'clave ya recogida',
            'chiave già ritirata'],
        'key_request' => ['Key request',
            'Demande de clé',
            'Schlüsselanfrage',
            'Solicitud de clave',
            'Richiesta di chiave'],
        'err_rate_limited' => ['Too many requests from this address today: try again tomorrow.',
            'Trop de demandes depuis cette adresse aujourd\'hui : réessayez demain.',
            'Zu viele Anfragen von dieser Adresse heute: Versuchen Sie es morgen erneut.',
            'Demasiadas solicitudes desde esta dirección hoy: vuelva a intentarlo mañana.',
            'Troppe richieste da questo indirizzo oggi: riprovate domani.'],
        'err_mail_unavailable' => ['The Kashef server cannot send e-mail right now: try again later.',
            'Le serveur Kashef ne peut pas envoyer de courriel pour le moment : réessayez plus tard.',
            'Der Kashef-Server kann derzeit keine E-Mails senden: Versuchen Sie es später erneut.',
            'El servidor Kashef no puede enviar correo ahora mismo: vuelva a intentarlo más tarde.',
            'Il server Kashef non può inviare e-mail in questo momento: riprovate più tardi.'],
        'err_busy' => ['Too many requests are waiting: try again in a few days.',
            'Trop de demandes en attente : réessayez dans quelques jours.',
            'Zu viele Anfragen warten: Versuchen Sie es in einigen Tagen erneut.',
            'Hay demasiadas solicitudes en espera: vuelva a intentarlo dentro de unos días.',
            'Troppe richieste in attesa: riprovate tra qualche giorno.'],
        'err_invalid_email' => ['This e-mail address is not valid.',
            'Cette adresse électronique n\'est pas valide.',
            'Diese E-Mail-Adresse ist ungültig.',
            'Esta dirección de correo no es válida.',
            'Questo indirizzo e-mail non è valido.'],
        'f_server' => ['Kashef server',
            'Serveur Kashef',
            'Kashef-Server',
            'Servidor Kashef',
            'Server Kashef'],
        'f_server_help' => ['The Kashef server that analyses the copy (https only).',
            'Le serveur Kashef qui analyse la copie (https seulement).',
            'Der Kashef-Server, der die Kopie analysiert (nur https).',
            'El servidor Kashef que analiza la copia (solo https).',
            'Il server Kashef che analizza la copia (solo https).'],
        'f_apikey' => ['API key',
            'Clé d\'API',
            'API-Schlüssel',
            'Clave de API',
            'Chiave API'],
        'f_apikey_help' => ['Filled in automatically by the key request below, or paste a key received ' .
            'otherwise (starts with rs_).',
            'Remplie automatiquement par la demande de clé ci-dessous, ou collez une clé reçue autrement ' .
                '(commence par rs_).',
            'Wird durch die Schlüsselanfrage unten automatisch ausgefüllt, oder fügen Sie einen anderweitig ' .
                'erhaltenen Schlüssel ein (beginnt mit rs_).',
            'Se rellena automáticamente con la solicitud de clave de abajo, o pegue una clave recibida por ' .
                'otra vía (empieza por rs_).',
            'Compilata automaticamente dalla richiesta di chiave qui sotto, oppure incollate una chiave ' .
                'ricevuta altrimenti (inizia con rs_).'],
        'f_language' => ['Report language',
            'Langue du rapport',
            'Berichtssprache',
            'Idioma del informe',
            'Lingua del report'],
        'f_identity' => ['Pseudonymise names',
            'Pseudonymiser les noms',
            'Namen pseudonymisieren',
            'Seudonimizar los nombres',
            'Pseudonimizza i nomi'],
        'f_identity_help' => ['Replace host, domain and user names, e-mail and contact fields and MAC ' .
            'addresses by consistent pseudonyms. The findings do not change.',
            'Remplacer les noms d\'hôte, de domaine et d\'utilisateur, les champs de courriel et de contact et ' .
                'les adresses MAC par des pseudonymes cohérents. Les constats ne changent pas.',
            'Host-, Domänen- und Benutzernamen, E-Mail- und Kontaktfelder sowie MAC-Adressen durch ' .
                'einheitliche Pseudonyme ersetzen. Die Befunde ändern sich nicht.',
            'Sustituir los nombres de equipo, dominio y usuario, los campos de correo y contacto y las ' .
                'direcciones MAC por seudónimos coherentes. Los hallazgos no cambian.',
            'Sostituisce nomi host, di dominio e utente, campi e-mail e di contatto e indirizzi MAC con ' .
                'pseudonimi coerenti. I rilievi non cambiano.'],
        'f_keep_summary' => ['Keep score and findings 90 days',
            'Garder la note et les constats 90 jours',
            'Bewertung und Befunde 90 Tage behalten',
            'Conservar la nota y los hallazgos 90 días',
            'Conservare punteggio e rilievi 90 giorni'],
        'f_keep_summary_help' => ['When a report is deleted, the Kashef server keeps its score and the list of its ' .
            'findings (no report, no configuration) 90 days after the analysis, so that the next report shows what ' .
            'improved or degraded. Off: deleting a report also erases them.',
            'Quand un rapport est supprimé, le serveur Kashef garde sa note et la liste de ses constats (ni rapport ' .
                'ni configuration) 90 jours après l\'analyse, pour que le rapport suivant montre ce qui s\'est ' .
                'amélioré ou dégradé. Décoché : supprimer un rapport les efface aussi.',
            'Wird ein Bericht gelöscht, behält der Kashef-Server seine Bewertung und die Liste seiner ' .
                'Befunde (kein Bericht, keine Konfiguration) 90 Tage nach der Analyse, damit der nächste ' .
                'Bericht zeigt, was sich verbessert oder verschlechtert hat. Aus: Das Löschen eines ' .
                'Berichts entfernt sie ebenfalls.',
            'Cuando se elimina un informe, el servidor Kashef conserva su nota y la lista de sus hallazgos (sin ' .
                'informe ni configuración) 90 días después del análisis, para que el siguiente informe ' .
                'muestre lo que ha mejorado o empeorado. Desactivado: eliminar un informe también los borra.',
            'Quando un report viene eliminato, il server Kashef conserva il suo punteggio e l\'elenco dei suoi ' .
                'rilievi (nessun report, nessuna configurazione) 90 giorni dopo l\'analisi, perché il report ' .
                'successivo mostri ciò che è migliorato o peggiorato. Disattivato: eliminare un report li cancella.'],
        'f_descriptions' => ['Pseudonymise descriptions',
            'Pseudonymiser les descriptions',
            'Beschreibungen pseudonymisieren',
            'Seudonimizar las descripciones',
            'Pseudonimizza le descrizioni'],
        'f_descriptions_help' => ['Also replace rule and object descriptions (the report becomes harder to read).',
            'Remplacer aussi les descriptions des règles et des objets (le rapport devient plus difficile à lire).',
            'Auch Regel- und Objektbeschreibungen ersetzen (der Bericht wird schwerer lesbar).',
            'Sustituir también las descripciones de reglas y objetos (el informe se vuelve más difícil de leer).',
            'Sostituisce anche le descrizioni di regole e oggetti (il report diventa più difficile da leggere).'],
    ];

    public static function lang($gui)
    {
        $l = strtolower(substr((string)$gui, 0, 2));
        return isset(self::LANGS[$l]) ? $l : 'en';
    }

    public static function all($lang)
    {
        $i = self::LANGS[$lang] ?? 0;
        $out = [];
        foreach (self::T as $k => $v) {
            $out[$k] = $v[$i];
        }
        return $out;
    }
}
