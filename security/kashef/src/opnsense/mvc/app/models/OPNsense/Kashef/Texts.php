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
        'status_drop' => ['The score of the configuration went down from {b} to {a} after the last change: keep ' .
            'it or go back (Reporting > Kashef).',
            'La note de la configuration est passée de {b} à {a} après le dernier changement : le garder ou ' .
                'revenir en arrière (Rapports > Kashef).',
            'Die Bewertung der Konfiguration ist nach der letzten Änderung von {b} auf {a} gesunken: behalten ' .
                'oder zurückkehren (Berichte > Kashef).',
            'La nota de la configuración bajó de {b} a {a} tras el último cambio: conservarlo o volver atrás ' .
                '(Informes > Kashef).',
            'Il punteggio della configurazione è sceso da {b} a {a} dopo l\'ultima modifica: mantenerla o ' .
                'tornare indietro (Report > Kashef).'],
        'w_title' => ['Analyse every change',
            'Analyse à chaque changement',
            'Analyse bei jeder Änderung',
            'Análisis en cada cambio',
            'Analisi a ogni modifica'],
        'w_off' => ['Off: turn on "Analyse every change" in the settings above.',
            'Désactivée : cochez « Analyser chaque changement » dans les réglages ci-dessus.',
            'Aus: Aktivieren Sie oben „Jede Änderung analysieren“.',
            'Desactivado: active «Analizar cada cambio» en los ajustes de arriba.',
            'Disattivata: attivate «Analizza ogni modifica» nelle impostazioni qui sopra.'],
        'w_last' => ['Last change analysed:',
            'Dernier changement analysé :',
            'Zuletzt analysierte Änderung:',
            'Último cambio analizado:',
            'Ultima modifica analizzata:'],
        'w_none' => ['No change analysed yet: the next one will be (checked after each save and every 15 ' .
            'minutes).',
            'Aucun changement analysé pour l\'instant : le prochain le sera (vérifié après chaque enregistrement ' .
                'et toutes les 15 minutes).',
            'Noch keine Änderung analysiert: die nächste wird es (geprüft nach jedem Speichern und alle 15 ' .
                'Minuten).',
            'Aún no se ha analizado ningún cambio: el próximo lo será (se comprueba tras cada guardado y cada 15 ' .
                'minutos).',
            'Nessuna modifica analizzata finora: la prossima lo sarà (controllo dopo ogni salvataggio e ogni 15 ' .
                'minuti).'],
        'w_alert' => ['The score went down from {b} to {a} after the last change. If it was not intended, go ' .
            'back to the kept configuration — before clicking Apply, if the change is still pending.',
            'La note est passée de {b} à {a} après le dernier changement. ' .
                'S\'il n\'était pas voulu, revenez à la ' .
                'configuration gardée — avant de cliquer sur Appliquer si le changement est encore en attente.',
            'Die Bewertung ist nach der letzten Änderung von {b} auf {a} gesunken. War sie nicht beabsichtigt, ' .
                'kehren Sie zur behaltenen Konfiguration zurück — vor dem Klick auf Anwenden, falls die Änderung ' .
                'noch aussteht.',
            'La nota bajó de {b} a {a} tras el último cambio. Si no era intencionado, vuelva a la configuración ' .
                'conservada — antes de pulsar Aplicar si el cambio sigue pendiente.',
            'Il punteggio è sceso da {b} a {a} dopo l\'ultima modifica. Se non era voluta, tornate alla ' .
                'configurazione mantenuta — prima di cliccare Applica se la modifica è ancora in sospeso.'],
        'w_changes' => ['What changed since the kept configuration (secrets hidden):',
            'Ce qui a changé depuis la configuration gardée (secrets masqués) :',
            'Was sich seit der behaltenen Konfiguration geändert hat (Geheimnisse verborgen):',
            'Lo que cambió desde la configuración conservada (secretos ocultos):',
            'Cosa è cambiato rispetto alla configurazione mantenuta (segreti nascosti):'],
        'w_more' => ['… and {n} more.', '… et {n} de plus.', '… und {n} weitere.',
            '… y {n} más.', '… e altri {n}.'],
        'w_keep' => ['Keep the change',
            'Garder le changement',
            'Änderung behalten',
            'Conservar el cambio',
            'Mantenere la modifica'],
        'w_revert' => ['Go back to the kept configuration',
            'Revenir à la configuration gardée',
            'Zur behaltenen Konfiguration zurückkehren',
            'Volver a la configuración conservada',
            'Tornare alla configurazione mantenuta'],
        'w_keep_confirm' => ['Keep the current configuration as the new reference?',
            'Garder la configuration actuelle comme nouvelle référence ?',
            'Die aktuelle Konfiguration als neue Referenz behalten?',
            '¿Conservar la configuración actual como nueva referencia?',
            'Mantenere la configurazione attuale come nuovo riferimento?'],
        'w_revert_confirm' => ['Restore the WHOLE kept configuration and reload every service? Every change made ' .
            'since is undone, the ones listed here and any other.',
            'Restaurer TOUTE la configuration gardée et recharger tous les services ? Tous les changements faits ' .
                'depuis sont annulés, ceux listés ici comme les autres.',
            'Die GESAMTE behaltene Konfiguration wiederherstellen und alle Dienste neu laden? Alle seither ' .
                'vorgenommenen Änderungen werden rückgängig gemacht, die hier aufgeführten und alle anderen.',
            '¿Restaurar TODA la configuración conservada y recargar todos los servicios? Se deshacen todos los ' .
                'cambios hechos desde entonces, los listados aquí y los demás.',
            'Ripristinare TUTTA la configurazione mantenuta e ricaricare tutti i servizi? Tutte le modifiche ' .
                'fatte da allora vengono annullate, quelle elencate qui e le altre.'],
        'w_reverted' => ['The kept configuration is restored; the services reload in a few seconds.',
            'La configuration gardée est restaurée ; les services se rechargent dans quelques secondes.',
            'Die behaltene Konfiguration ist wiederhergestellt; die Dienste werden in einigen Sekunden neu ' .
                'geladen.',
            'La configuración conservada está restaurada; los servicios se recargan en unos segundos.',
            'La configurazione mantenuta è ripristinata; i servizi si ricaricano tra pochi secondi.'],
        'w_mail_sent' => ['The report was e-mailed to the address of the API key.',
            'Le rapport a été envoyé par courriel à l\'adresse de la clé d\'API.',
            'Der Bericht wurde an die Adresse des API-Schlüssels gesendet.',
            'El informe se envió por correo a la dirección de la clave de API.',
            'Il report è stato inviato per e-mail all\'indirizzo della chiave API.'],
        'w_mail_no_address' => ['No report e-mailed: this API key has no address on the Kashef server.',
            'Aucun rapport envoyé par courriel : cette clé d\'API n\'a pas d\'adresse sur le serveur Kashef.',
            'Kein Bericht per E-Mail: Dieser API-Schlüssel hat keine Adresse auf dem Kashef-Server.',
            'Ningún informe enviado por correo: esta clave de API no tiene dirección en el servidor Kashef.',
            'Nessun report inviato per e-mail: questa chiave API non ha un indirizzo sul server Kashef.'],
        'w_error' => ['Last round failed:',
            'Dernier passage en échec :',
            'Letzter Durchlauf fehlgeschlagen:',
            'Última pasada fallida:',
            'Ultimo passaggio non riuscito:'],
        'f_zenarmor' => ['Also audit Zenarmor',
            'Auditer aussi Zenarmor',
            'Auch Zenarmor prüfen',
            'Auditar también Zenarmor',
            'Verificare anche Zenarmor'],
        'f_zenarmor_help' => ['Join the Zenarmor policies to the copy: categories, applications and sites blocked or ' .
                'allowed, protected interfaces, TLS inspection. Its passwords, API keys, user list and ' .
                'traffic reports never leave the firewall. With "Analyse every change", a change made in ' .
                'Zenarmor alone does not start an analysis.',
            'Joindre à la copie les politiques de Zenarmor : catégories, applications et sites ' .
                'bloqués ou autorisés, interfaces protégées, inspection TLS. Ses mots de passe, clés ' .
                'd\'API, liste d\'utilisateurs et rapports de trafic ne quittent jamais le pare-feu. Avec ' .
                '« Analyser chaque changement », un changement fait seulement dans Zenarmor ne lance pas ' .
                'd\'analyse.',
            'Der Kopie die Zenarmor-Richtlinien beifügen: gesperrte oder erlaubte Kategorien, ' .
                'Anwendungen und Websites, geschützte Schnittstellen, TLS-Inspektion. Passwörter, ' .
                'API-Schlüssel, Benutzerliste und Verkehrsberichte von Zenarmor verlassen die Firewall ' .
                'nie. Mit „Jede Änderung analysieren“ löst eine nur in Zenarmor vorgenommene Änderung ' .
                'keine Analyse aus.',
            'Añadir a la copia las políticas de Zenarmor: categorías, aplicaciones y sitios ' .
                'bloqueados o permitidos, interfaces protegidas, inspección TLS. Sus contraseñas, claves ' .
                'de API, lista de usuarios e informes de tráfico nunca salen del cortafuegos. Con ' .
                '«Analizar cada cambio», un cambio hecho solo en Zenarmor no inicia ningún análisis.',
            'Aggiungere alla copia i criteri di Zenarmor: categorie, applicazioni e siti bloccati o ' .
                'consentiti, interfacce protette, ispezione TLS. Le sue password, le chiavi API, ' .
                'l\'elenco degli utenti e i report sul traffico non lasciano mai il firewall. Con ' .
                '«Analizza ogni modifica», una modifica fatta solo in Zenarmor non avvia alcuna analisi.'],
        'z_offer' => ['Zenarmor is installed on this firewall. Its policies are not in the OPNsense ' .
                'configuration: without them, the report cannot say what Zenarmor lets through.',
            'Zenarmor est installé sur ce pare-feu. Ses politiques ne sont pas dans la configuration ' .
                'd\'OPNsense : sans elles, le rapport ne peut pas dire ce que Zenarmor laisse passer.',
            'Zenarmor ist auf dieser Firewall installiert. Seine Richtlinien stehen nicht in der ' .
                'OPNsense-Konfiguration: Ohne sie kann der Bericht nicht sagen, was Zenarmor durchlässt.',
            'Zenarmor está instalado en este cortafuegos. Sus políticas no están en la configuración ' .
                'de OPNsense: sin ellas, el informe no puede decir qué deja pasar Zenarmor.',
            'Zenarmor è installato su questo firewall. I suoi criteri non sono nella configurazione ' .
                'di OPNsense: senza di essi il report non può dire che cosa Zenarmor lascia passare.'],
        'z_on' => ['The Zenarmor policies will be joined to the copy.',
            'Les politiques de Zenarmor seront jointes à la copie.',
            'Die Zenarmor-Richtlinien werden der Kopie beigefügt.',
            'Las políticas de Zenarmor se añadirán a la copia.',
            'I criteri di Zenarmor saranno aggiunti alla copia.'],
        'z_preview' => ['Joined Zenarmor settings (policies: {n})',
            'Réglages de Zenarmor joints (politiques : {n})',
            'Beigefügte Zenarmor-Einstellungen (Richtlinien: {n})',
            'Ajustes de Zenarmor añadidos (políticas: {n})',
            'Impostazioni di Zenarmor aggiunte (criteri: {n})'],
        'f_watch' => ['Analyse every change',
            'Analyser chaque changement',
            'Jede Änderung analysieren',
            'Analizar cada cambio',
            'Analizza ogni modifica'],
        'f_watch_help' => ['After each change of the configuration, the sanitised copy is sent without asking ' .
            'again and its score compared with the kept configuration\'s. A lower score raises an alert in the ' .
            'system status of every page, with the choice to keep the change or go back to the kept ' .
            'configuration.',
            'Après chaque changement de la configuration, la copie expurgée est envoyée sans nouvelle ' .
                'confirmation et sa note comparée à celle de la configuration gardée. Une note plus basse ' .
                'déclenche une alerte dans l\'état du système de chaque page, avec le choix de garder le ' .
                'changement ou de revenir à la configuration gardée.',
            'Nach jeder Änderung der Konfiguration wird die bereinigte Kopie ohne erneute Bestätigung gesendet ' .
                'und ihre Bewertung mit der der behaltenen Konfiguration verglichen. Eine niedrigere Bewertung ' .
                'löst eine Warnung im Systemstatus jeder Seite aus, mit der Wahl, die Änderung zu behalten oder ' .
                'zur behaltenen Konfiguration zurückzukehren.',
            'Tras cada cambio de la configuración, la copia depurada se envía sin nueva confirmación y su nota ' .
                'se compara con la de la configuración conservada. Una nota más baja genera una alerta en el ' .
                'estado del sistema de cada página, con la opción de conservar el cambio o volver a la ' .
                'configuración conservada.',
            'Dopo ogni modifica della configurazione, la copia ripulita viene inviata senza nuova conferma e il ' .
                'suo punteggio confrontato con quello della configurazione mantenuta. Un punteggio più basso ' .
                'genera un avviso nello stato del sistema di ogni pagina, con la scelta di mantenere la modifica ' .
                'o tornare alla configurazione mantenuta.'],
        'f_notify' => ['E-mail each report',
            'Envoyer chaque rapport par courriel',
            'Jeden Bericht per E-Mail senden',
            'Enviar cada informe por correo',
            'Inviare ogni report per e-mail'],
        'f_notify_help' => ['With "Analyse every change": the Kashef server e-mails each report to the address ' .
            'of the API key (the one verified when the key was requested).',
            'Avec « Analyser chaque changement » : le serveur Kashef envoie chaque rapport par courriel à ' .
                'l\'adresse de la clé d\'API (celle vérifiée lors de la demande de clé).',
            'Mit „Jede Änderung analysieren“: Der Kashef-Server sendet jeden Bericht an die Adresse des ' .
                'API-Schlüssels (die bei der Anfrage bestätigte).',
            'Con «Analizar cada cambio»: el servidor Kashef envía cada informe por correo a la dirección de la ' .
                'clave de API (la verificada al solicitarla).',
            'Con «Analizza ogni modifica»: il server Kashef invia ogni report per e-mail all\'indirizzo della ' .
                'chiave API (quello verificato alla richiesta).'],
        'select' => ['Select',
            'Sélectionner',
            'Auswählen',
            'Seleccionar',
            'Seleziona'],
        'select_all' => ['Select all reports',
            'Sélectionner tous les rapports',
            'Alle Berichte auswählen',
            'Seleccionar todos los informes',
            'Seleziona tutti i report'],
        'delete_sel' => ['Delete the selected reports',
            'Supprimer les rapports sélectionnés',
            'Ausgewählte Berichte löschen',
            'Eliminar los informes seleccionados',
            'Elimina i report selezionati'],
        'delete_sel_confirm' => ['Delete {n} report(s) from this firewall and from the Kashef server?',
            'Supprimer {n} rapport(s) de ce pare-feu et du serveur Kashef ?',
            '{n} Bericht(e) von dieser Firewall und vom Kashef-Server löschen?',
            '¿Eliminar {n} informe(s) de este cortafuegos y del servidor Kashef?',
            'Eliminare {n} report da questo firewall e dal server Kashef?'],
        'delete_failed' => ['{n} report(s) could not be deleted from the server and stay listed: try again ' .
            'later.',
            '{n} rapport(s) n\'ont pas pu être supprimés du serveur et restent dans la liste : ' .
                'réessayez plus tard.',
            '{n} Bericht(e) konnten auf dem Server nicht gelöscht werden und bleiben in der Liste: ' .
                'später erneut versuchen.',
            '{n} informe(s) no se pudieron eliminar del servidor y siguen en la lista: inténtelo más ' .
                'tarde.',
            '{n} report non eliminati dal server restano in elenco: riprovare più tardi.'],
        'v_title' => ['Logging for Raqib',
            'Journalisation pour Raqib',
            'Protokollierung für Raqib',
            'Registro para Raqib',
            'Registrazione per Raqib'],
        'v_notclient' => ['Reserved for Raqib clients: this firewall has no enabled TLS log destination ' .
            'with a certificate issued by Raqib (System > Settings > Logging > Remote).',
            'Réservé aux clients de Raqib : ce pare-feu n\'a aucune destination de journaux TLS active ' .
                'avec un certificat émis par Raqib (Système > Paramètres > Journalisation > Distant).',
            'Nur für Raqib-Kunden: Diese Firewall hat kein aktives TLS-Protokollziel mit einem von ' .
                'Raqib ausgestellten Zertifikat (System > Einstellungen > Protokollierung > Remote).',
            'Reservado a los clientes de Raqib: este cortafuegos no tiene ningún destino de registros ' .
                'TLS activo con un certificado emitido por Raqib (Sistema > Configuración > Registro > ' .
                'Remoto).',
            'Riservato ai clienti Raqib: questo firewall non ha alcuna destinazione TLS attiva con un ' .
                'certificato emesso da Raqib (Sistema > Impostazioni > Registrazione > Remoto).'],
        'v_on' => ['sent',
            'envoyé',
            'gesendet',
            'enviado',
            'inviato'],
        'v_off' => ['not sent',
            'non envoyé',
            'nicht gesendet',
            'no enviado',
            'non inviato'],
        'v_apply' => ['Turn on the ticked lines',
            'Activer les lignes cochées',
            'Angekreuzte Zeilen aktivieren',
            'Activar las líneas marcadas',
            'Attiva le righe spuntate'],
        'v_undo' => ['Undo the changes made here',
            'Annuler les changements faits ici',
            'Hier gemachte Änderungen rückgängig machen',
            'Deshacer los cambios hechos aquí',
            'Annulla le modifiche fatte qui'],
        'v_all' => ['Everything this page knows is sent to Raqib.',
            'Tout ce que cette page connaît est envoyé à Raqib.',
            'Alles, was diese Seite kennt, wird an Raqib gesendet.',
            'Todo lo que esta página conoce se envía a Raqib.',
            'Tutto ciò che questa pagina conosce è inviato a Raqib.'],
        'v_done' => ['Done. The service concerned has been reloaded.',
            'C\'est fait. Le service concerné a été rechargé.',
            'Erledigt. Der betroffene Dienst wurde neu geladen.',
            'Hecho. El servicio afectado se ha recargado.',
            'Fatto. Il servizio interessato è stato ricaricato.'],
        'v_partial' => ['The configuration is saved, but a reload failed:',
            'La configuration est enregistrée, mais un rechargement a échoué :',
            'Die Konfiguration ist gespeichert, aber ein Neuladen ist fehlgeschlagen:',
            'La configuración está guardada, pero falló una recarga:',
            'La configurazione è salvata, ma un ricaricamento è fallito:'],
        'v_confirm' => ['Change the configuration of this firewall and reload the services concerned?',
            'Modifier la configuration de ce pare-feu et recharger les services concernés ?',
            'Die Konfiguration dieser Firewall ändern und die betroffenen Dienste neu laden?',
            '¿Cambiar la configuración de este cortafuegos y recargar los servicios afectados?',
            'Modificare la configurazione di questo firewall e ricaricare i servizi interessati?'],
        'v_confirm_dns' => ['DNS queries show which sites each person visits: personal data. Have the ' .
            'users been informed, and do you agree to send them to Raqib?',
            'Les requêtes DNS montrent les sites que chaque personne visite : ce sont des données ' .
                'personnelles. Les utilisateurs en sont-ils informés, et acceptez-vous de les envoyer à ' .
                'Raqib ?',
            'DNS-Anfragen zeigen, welche Websites jede Person besucht: personenbezogene Daten. Sind die ' .
                'Benutzer informiert, und stimmen Sie dem Senden an Raqib zu?',
            'Las consultas DNS muestran los sitios que visita cada persona: son datos personales. ¿Se ' .
                'ha informado a los usuarios y acepta enviarlas a Raqib?',
            'Le richieste DNS mostrano i siti visitati da ogni persona: sono dati personali. Gli utenti ' .
                'sono informati e si accetta di inviarle a Raqib?'],
        'v_undo_confirm' => ['Turn off again what was turned on from this page?',
            'Désactiver ce qui a été activé depuis cette page ?',
            'Wieder ausschalten, was auf dieser Seite aktiviert wurde?',
            '¿Desactivar lo que se activó desde esta página?',
            'Disattivare ciò che è stato attivato da questa pagina?'],
        'v_target' => ['Every program and level',
            'Tous les programmes et niveaux',
            'Alle Programme und Stufen',
            'Todos los programas y niveles',
            'Tutti i programmi e livelli'],
        'v_target_help' => ['The destination to Raqib filters some programs, levels or facilities: what it ' .
            'filters never arrives. Restarts the log service.',
            'La destination vers Raqib filtre des programmes, des niveaux ou des catégories : ce ' .
                'qu\'elle filtre n\'arrive jamais. Redémarre le service de journaux.',
            'Das Ziel zu Raqib filtert Programme, Stufen oder Kategorien: Gefiltertes kommt nie an. ' .
                'Startet den Protokolldienst neu.',
            'El destino hacia Raqib filtra programas, niveles o categorías: lo filtrado nunca llega. ' .
                'Reinicia el servicio de registros.',
            'La destinazione verso Raqib filtra programmi, livelli o categorie: ciò che filtra non ' .
                'arriva mai. Riavvia il servizio di log.'],
        'v_ids' => ['Intrusion detection alerts (Suricata)',
            'Alertes de détection d\'intrusion (Suricata)',
            'Alarme der Angriffserkennung (Suricata)',
            'Alertas de detección de intrusiones (Suricata)',
            'Avvisi di rilevamento intrusioni (Suricata)'],
        'v_ids_help' => ['Alerts with their signature, category and details (EVE format). Rulesets ' .
            'enabled: {n}. Restarts Suricata; in IPS mode, traffic can pause a few seconds.',
            'Alertes avec leur signature, leur catégorie et leurs détails (format EVE). Jeux de règles ' .
                'activés : {n}. Redémarre Suricata ; en mode IPS, le trafic peut s\'interrompre quelques ' .
                'secondes.',
            'Alarme mit Signatur, Kategorie und Details (EVE-Format). Aktive Regelsätze: {n}. Startet ' .
                'Suricata neu; im IPS-Modus kann der Verkehr einige Sekunden stocken.',
            'Alertas con su firma, categoría y detalles (formato EVE). Conjuntos de reglas activos: ' .
                '{n}. Reinicia Suricata; en modo IPS el tráfico puede detenerse unos segundos.',
            'Avvisi con firma, categoria e dettagli (formato EVE). Insiemi di regole attivi: {n}. ' .
                'Riavvia Suricata; in modalità IPS il traffico può fermarsi alcuni secondi.'],
        'v_ids_norules' => ['No ruleset is installed: Suricata runs but detects nothing (Services > ' .
            'Intrusion Detection > Administration > Download).',
            'Aucun jeu de règles n\'est installé : Suricata tourne mais ne détecte rien (Services > ' .
                'Détection d\'intrusion > Administration > Téléchargement).',
            'Kein Regelsatz ist installiert: Suricata läuft, erkennt aber nichts (Dienste > ' .
                'Einbruchserkennung > Administration > Download).',
            'No hay ningún conjunto de reglas instalado: Suricata funciona pero no detecta nada (Servicios ' .
                '> Detección de intrusiones > Administración > Descargar).',
            'Nessun insieme di regole installato: Suricata gira ma non rileva nulla (Servizi > Rilevamento ' .
                'intrusioni > Amministrazione > Download).'],
        'v_crowdsec' => ['Connections blocked by CrowdSec',
            'Connexions bloquées par CrowdSec',
            'Von CrowdSec blockierte Verbindungen',
            'Conexiones bloqueadas por CrowdSec',
            'Connessioni bloccate da CrowdSec'],
        'v_crowdsec_help' => ['One log line per connection refused because of CrowdSec\'s lists. Reloads ' .
            'the filter rules.',
            'Une ligne de journal par connexion refusée à cause des listes de CrowdSec. Recharge les ' .
                'règles de filtrage.',
            'Eine Protokollzeile je Verbindung, die wegen der CrowdSec-Listen abgelehnt wird. Lädt die ' .
                'Filterregeln neu.',
            'Una línea de registro por conexión rechazada por las listas de CrowdSec. Recarga las ' .
                'reglas de filtrado.',
            'Una riga di log per ogni connessione rifiutata dalle liste di CrowdSec. Ricarica le regole ' .
                'di filtro.'],
        'v_defaultblock' => ['Connections refused by default',
            'Connexions refusées par défaut',
            'Standardmäßig abgelehnte Verbindungen',
            'Conexiones rechazadas por defecto',
            'Connessioni rifiutate per impostazione predefinita'],
        'v_defaultblock_help' => ['What no rule allows: scans and attempts. Reloads the filter rules.',
            'Ce qu\'aucune règle n\'autorise : balayages et tentatives. Recharge les règles de filtrage.',
            'Was keine Regel erlaubt: Scans und Versuche. Lädt die Filterregeln neu.',
            'Lo que ninguna regla permite: escaneos e intentos. Recarga las reglas de filtrado.',
            'Ciò che nessuna regola consente: scansioni e tentativi. Ricarica le regole di filtro.'],
        'v_rules' => ['Filter rules that log nothing',
            'Règles de filtrage qui ne journalisent rien',
            'Filterregeln ohne Protokoll',
            'Reglas de filtrado que no registran nada',
            'Regole di filtro che non registrano nulla'],
        'v_rules_help' => ['Enabled rules without logging: {n}. This item sends the most lines. Reloads ' .
            'the filter rules.',
            'Règles actives sans journalisation : {n}. C\'est la ligne qui envoie le plus de journaux. ' .
                'Recharge les règles de filtrage.',
            'Aktive Regeln ohne Protokollierung: {n}. Dieser Punkt sendet die meisten Zeilen. Lädt die ' .
                'Filterregeln neu.',
            'Reglas activas sin registro: {n}. Es la línea que más registros envía. Recarga las reglas ' .
                'de filtrado.',
            'Regole attive senza registrazione: {n}. È la voce che invia più righe. Ricarica le regole ' .
                'di filtro.'],
        'v_unbound' => ['DNS queries and replies (Unbound)',
            'Requêtes et réponses DNS (Unbound)',
            'DNS-Anfragen und -Antworten (Unbound)',
            'Consultas y respuestas DNS (Unbound)',
            'Richieste e risposte DNS (Unbound)'],
        'v_unbound_help' => ['Personal data: asked separately. Finds infected machines by the names they ' .
            'ask for. Restarts the DNS resolver (a few seconds without DNS).',
            'Données personnelles : confirmation séparée. Repère les machines infectées par les noms ' .
                'qu\'elles demandent. Redémarre le résolveur DNS (quelques secondes sans DNS).',
            'Personenbezogene Daten: gesondert gefragt. Findet infizierte Geräte anhand der angefragten ' .
                'Namen. Startet den DNS-Resolver neu (einige Sekunden ohne DNS).',
            'Datos personales: confirmación aparte. Detecta equipos infectados por los nombres que ' .
                'consultan. Reinicia el resolutor DNS (unos segundos sin DNS).',
            'Dati personali: conferma separata. Individua le macchine infette dai nomi richiesti. ' .
                'Riavvia il resolver DNS (alcuni secondi senza DNS).'],
        'v_dnsmasq' => ['DNS queries and replies (Dnsmasq)',
            'Requêtes et réponses DNS (Dnsmasq)',
            'DNS-Anfragen und -Antworten (Dnsmasq)',
            'Consultas y respuestas DNS (Dnsmasq)',
            'Richieste e risposte DNS (Dnsmasq)'],
        'v_dnsmasq_help' => ['Personal data: asked separately. Finds infected machines by the names they ' .
            'ask for. Restarts the DNS resolver (a few seconds without DNS).',
            'Données personnelles : confirmation séparée. Repère les machines infectées par les noms ' .
                'qu\'elles demandent. Redémarre le résolveur DNS (quelques secondes sans DNS).',
            'Personenbezogene Daten: gesondert gefragt. Findet infizierte Geräte anhand der angefragten ' .
                'Namen. Startet den DNS-Resolver neu (einige Sekunden ohne DNS).',
            'Datos personales: confirmación aparte. Detecta equipos infectados por los nombres que ' .
                'consultan. Reinicia el resolutor DNS (unos segundos sin DNS).',
            'Dati personali: conferma separata. Individua le macchine infette dai nomi richiesti. ' .
                'Riavvia il resolver DNS (alcuni secondi senza DNS).'],
        'z_on' => ['on',
            'activé',
            'aktiv',
            'activado',
            'attivo'],
        'z_off' => ['off',
            'désactivé',
            'inaktiv',
            'desactivado',
            'disattivato'],
        'z_all' => ['Every setting this page knows is on.',
            'Tous les réglages que connaît cette page sont activés.',
            'Alle Einstellungen, die diese Seite kennt, sind aktiv.',
            'Todos los ajustes que conoce esta página están activados.',
            'Tutte le impostazioni note a questa pagina sono attive.'],
        'z_partial' => ['Zenarmor refused or failed for:',
            'Zenarmor a refusé ou échoué pour :',
            'Zenarmor hat abgelehnt oder ist gescheitert bei:',
            'Zenarmor rechazó o falló en:',
            'Zenarmor ha rifiutato o non è riuscito per:'],
        'z_confirm' => ['Change these Zenarmor settings? Zenarmor reloads its policies (a few seconds).',
            'Modifier ces réglages de Zenarmor ? Zenarmor recharge ses politiques (quelques secondes).',
            'Diese Zenarmor-Einstellungen ändern? Zenarmor lädt seine Richtlinien neu (einige Sekunden).',
            '¿Cambiar estos ajustes de Zenarmor? Zenarmor recarga sus políticas (unos segundos).',
            'Modificare queste impostazioni di Zenarmor? Zenarmor ricarica le sue policy (alcuni secondi).'],
        'z_cti' => ['Cloud Threat Intelligence',
            'Cloud Threat Intelligence',
            'Cloud Threat Intelligence',
            'Cloud Threat Intelligence',
            'Cloud Threat Intelligence'],
        'z_cti_help' => ['Zenarmor asks its cloud about each new site: malware and phishing are recognised the day ' .
            'they appear, not only from local lists. Available without a subscription. Zenarmor > Settings > Cloud ' .
            'Threat Intelligence.',
            'Zenarmor interroge son nuage pour chaque nouveau site : logiciels malveillants et hameçonnage sont ' .
                'reconnus dès leur apparition, pas seulement par des listes locales. Disponible sans abonnement. ' .
                'Zenarmor > Settings > Cloud Threat Intelligence.',
            'Zenarmor fragt für jede neue Website seine Cloud ab: Schadsoftware und Phishing werden ab ihrem ' .
                'Auftauchen erkannt, nicht nur über lokale Listen. Ohne Abonnement verfügbar. Zenarmor > ' .
                'Settings > ' .
                'Cloud Threat Intelligence.',
            'Zenarmor consulta su nube por cada sitio nuevo: el malware y el phishing se reconocen desde que ' .
                'aparecen, no solo por listas locales. Disponible sin suscripción. Zenarmor > Settings > Cloud ' .
                'Threat Intelligence.',
            'Zenarmor interroga il suo cloud per ogni nuovo sito: malware e phishing sono riconosciuti appena ' .
                'compaiono, non solo da elenchi locali. Disponibile senza abbonamento. Zenarmor > Settings > Cloud ' .
                'Threat Intelligence.'],
        'z_quic' => ['Block QUIC (HTTP/3)',
            'Bloquer QUIC (HTTP/3)',
            'QUIC (HTTP/3) sperren',
            'Bloquear QUIC (HTTP/3)',
            'Bloccare QUIC (HTTP/3)'],
        'z_quic_help' => ['Policies letting QUIC through: {n}. TLS inspection cannot decrypt QUIC and no block page ' .
            'shows on it; once it is blocked, browsers use HTTPS over TCP and sites keep working. Available without ' .
            'a subscription. Zenarmor > Policies > App Controls, "Quic UDP Connection".',
            'Politiques qui laissent passer QUIC : {n}. L\'inspection TLS ne déchiffre pas QUIC et aucune page de ' .
                'blocage ne s\'y affiche ; bloqué, les navigateurs passent en HTTPS sur TCP et les sites restent ' .
                'accessibles. Disponible sans abonnement. Zenarmor > Policies > App Controls, « Quic UDP Connection ' .
                '».',
            'Richtlinien, die QUIC durchlassen: {n}. Die TLS-Inspektion entschlüsselt QUIC nicht und zeigt darauf ' .
                'keine Sperrseite; gesperrt, nutzen Browser HTTPS über TCP und die Websites bleiben erreichbar. ' .
                'Ohne ' .
                'Abonnement verfügbar. Zenarmor > Policies > App Controls, „Quic UDP Connection“.',
            'Políticas que dejan pasar QUIC: {n}. La inspección TLS no descifra QUIC y no muestra en él ninguna ' .
                'página de bloqueo; bloqueado, los navegadores usan HTTPS sobre TCP y los sitios siguen accesibles. ' .
                'Disponible sin suscripción. Zenarmor > Policies > App Controls, «Quic UDP Connection».',
            'Policy che lasciano passare QUIC: {n}. L\'ispezione TLS non decifra QUIC e non vi mostra pagine di ' .
                'blocco; bloccato, i browser usano HTTPS su TCP e i siti restano raggiungibili. Disponibile senza ' .
                'abbonamento. Zenarmor > Policies > App Controls, «Quic UDP Connection».'],
        'z_managed' => ['{n} policy(ies) managed from Zenconsole are left as they are: change them there.',
            '{n} politique(s) gérée(s) depuis Zenconsole restent telles quelles : modifiez-les là-bas.',
            '{n} von Zenconsole verwaltete Richtlinie(n) bleiben unverändert: dort ändern.',
            '{n} política(s) gestionada(s) desde Zenconsole quedan como están: cámbielas allí.',
            '{n} policy gestite da Zenconsole restano invariate: modificarle lì.'],
        'r_title' => ['Settings recommended by Kashef',
            'Réglages recommandés par Kashef',
            'Von Kashef empfohlene Einstellungen',
            'Ajustes recomendados por Kashef',
            'Impostazioni raccomandate da Kashef'],
        'r_intro' => ['Nothing changes until you tick a line and confirm. Each change is made the way OPNsense or ' .
            'Zenarmor make it on their own pages, and can be undone here.',
            'Rien ne change avant que vous cochiez une ligne et confirmiez. Chaque changement est fait comme ' .
            'OPNsense ou Zenarmor le font sur leurs propres pages, et peut être annulé ici.',
            'Nichts ändert sich, bevor Sie eine Zeile ankreuzen und bestätigen. Jede Änderung erfolgt wie auf ' .
            'den Seiten von OPNsense oder Zenarmor und kann hier rückgängig gemacht werden.',
            'Nada cambia hasta que marque una línea y confirme. Cada cambio se hace como lo hacen OPNsense o ' .
            'Zenarmor en sus propias páginas, y puede deshacerse aquí.',
            'Nulla cambia finché non si spunta una riga e si conferma. Ogni modifica è fatta come la fanno ' .
            'OPNsense o Zenarmor nelle loro pagine, e può essere annullata qui.'],
        'v_lead' => ['What this firewall does not send to Raqib yet.',
            'Ce que ce pare-feu n\'envoie pas encore à Raqib.',
            'Was diese Firewall noch nicht an Raqib sendet.',
            'Lo que este cortafuegos aún no envía a Raqib.',
            'Ciò che questo firewall non invia ancora a Raqib.'],
        'z_head' => ['Zenarmor',
            'Zenarmor',
            'Zenarmor',
            'Zenarmor',
            'Zenarmor'],
        'z_security' => ['Block malware and phishing sites',
            'Bloquer les sites malveillants et d\'hameçonnage',
            'Schadsoftware- und Phishing-Websites sperren',
            'Bloquear sitios de malware y phishing',
            'Bloccare i siti di malware e phishing'],
        'z_security_help' => ['Policies letting Malware/Virus or Phishing through: {n}. Available without a ' .
            'subscription. Zenarmor > Policies > Security.',
            'Politiques qui laissent passer Malware/Virus ou Phishing : {n}. Disponible sans abonnement. Zenarmor ' .
                '> Policies > Security.',
            'Richtlinien, die Malware/Virus oder Phishing durchlassen: {n}. Ohne Abonnement verfügbar. Zenarmor > ' .
                'Policies > Security.',
            'Políticas que dejan pasar Malware/Virus o Phishing: {n}. Disponible sin suscripción. Zenarmor > ' .
                'Policies > Security.',
            'Policy che lasciano passare Malware/Virus o Phishing: {n}. Disponibile senza abbonamento. Zenarmor > ' .
                'Policies > Security.'],
        'z_doh' => ['Block DNS over HTTPS',
            'Bloquer le DNS sur HTTPS',
            'DNS über HTTPS sperren',
            'Bloquear DNS sobre HTTPS',
            'Bloccare il DNS su HTTPS'],
        'z_doh_help' => ['Policies letting it through: {n}. A browser using DNS over HTTPS bypasses the ' .
            'firewall\'s DNS: its filtering and its DNS logs. Once blocked, browsers fall back to the normal DNS. ' .
            'Available without a subscription.',
            'Politiques qui le laissent passer : {n}. Un navigateur en DNS sur HTTPS contourne le DNS du pare-feu, ' .
                'son filtrage et ses journaux DNS. Bloqué, les navigateurs reviennent au DNS normal. Disponible ' .
                'sans abonnement.',
            'Richtlinien, die es durchlassen: {n}. Ein Browser mit DNS über HTTPS umgeht das DNS der Firewall, ' .
                'ihre Filterung und ihre DNS-Protokolle. Gesperrt, kehren Browser zum normalen DNS zurück. Ohne ' .
                'Abonnement verfügbar.',
            'Políticas que lo dejan pasar: {n}. Un navegador con DNS sobre HTTPS elude el DNS del cortafuegos, su ' .
                'filtrado y sus registros DNS. Bloqueado, los navegadores vuelven al DNS normal. Disponible sin ' .
                'suscripción.',
            'Policy che lo lasciano passare: {n}. Un browser con DNS su HTTPS aggira il DNS del firewall, il suo ' .
                'filtro e i suoi log DNS. Bloccato, i browser tornano al DNS normale. Disponibile senza ' .
                'abbonamento.'],
        'z_advanced' => ['Block botnets, outbreaks and spyware (Advanced Security)',
            'Bloquer botnets, épidémies et logiciels espions (Advanced Security)',
            'Botnets, Ausbrüche und Spyware sperren (Advanced Security)',
            'Bloquear botnets, brotes y spyware (Advanced Security)',
            'Bloccare botnet, epidemie e spyware (Advanced Security)'],
        'z_advanced_help' => ['Policies letting malicious advanced categories through (botnet C&C and DGA, recent ' .
            'outbreaks, compromised sites, spyware, keyloggers, DNS tunnelling): {n}. Needs a Zenarmor ' .
            'subscription.',
            'Politiques qui laissent passer des catégories avancées malveillantes (botnets, épidémies ' .
                'récentes, sites compromis, logiciels espions, enregistreurs de frappe, tunnels DNS) : {n}. ' .
                'Demande un abonnement Zenarmor.',
            'Richtlinien, die bösartige erweiterte Kategorien durchlassen (Botnets, aktuelle Ausbrüche, ' .
                'kompromittierte Websites, Spyware, Keylogger, DNS-Tunnel): {n}. Erfordert ein Zenarmor-Abonnement.',
            'Políticas que dejan pasar categorías avanzadas maliciosas (botnets, brotes recientes, sitios ' .
                'comprometidos, spyware, keyloggers, túneles DNS): {n}. Requiere una suscripción de Zenarmor.',
            'Policy che lasciano passare categorie avanzate malevole (botnet, epidemie recenti, siti compromessi, ' .
                'spyware, keylogger, tunnel DNS): {n}. Richiede un abbonamento Zenarmor.'],
        'z_stream' => ['Send Zenarmor sessions to Raqib',
            'Envoyer les sessions Zenarmor à Raqib',
            'Zenarmor-Sitzungen an Raqib senden',
            'Enviar las sesiones de Zenarmor a Raqib',
            'Inviare le sessioni Zenarmor a Raqib'],
        'z_stream_help' => ['Connections, web, DNS, TLS and alerts seen by Zenarmor, relayed through the local log ' .
            'to Raqib (Settings > Reporting & Data > Stream Reporting Data). Personal data: asked separately. ' .
            'Needs a Zenarmor subscription and logs sent to Raqib.',
            'Connexions, web, DNS, TLS et alertes vus par Zenarmor, relayés par le journal local jusqu\'à Raqib ' .
                '(Settings > Reporting & Data > Stream Reporting Data). Données personnelles : confirmation ' .
                'séparée. Demande un abonnement Zenarmor et l\'envoi des journaux à Raqib.',
            'Verbindungen, Web, DNS, TLS und Warnungen von Zenarmor, über das lokale Protokoll an Raqib ' .
                'weitergeleitet (Settings > Reporting & Data > Stream Reporting Data). Personenbezogene Daten: ' .
                'gesondert gefragt. Erfordert ein Zenarmor-Abonnement und den Versand der Protokolle an Raqib.',
            'Conexiones, web, DNS, TLS y alertas vistas por Zenarmor, reenviadas por el registro local hasta Raqib ' .
                '(Settings > Reporting & Data > Stream Reporting Data). Datos personales: confirmación aparte. ' .
                'Requiere una suscripción de Zenarmor y el envío de registros a Raqib.',
            'Connessioni, web, DNS, TLS e avvisi visti da Zenarmor, inoltrati dal log locale fino a Raqib ' .
                '(Settings > Reporting & Data > Stream Reporting Data). Dati personali: conferma separata. ' .
                'Richiede un abbonamento Zenarmor e l\'invio dei log a Raqib.'],
        'z_blocked_licence' => ['Not available with this Zenarmor licence (Free, or expired).',
            'Indisponible avec cette licence Zenarmor (gratuite ou expirée).',
            'Mit dieser Zenarmor-Lizenz nicht verfügbar (kostenlos oder abgelaufen).',
            'No disponible con esta licencia de Zenarmor (gratuita o caducada).',
            'Non disponibile con questa licenza Zenarmor (gratuita o scaduta).'],
        'z_blocked_raqib' => ['Available once this firewall sends its logs to Raqib.',
            'Disponible quand ce pare-feu envoie ses journaux à Raqib.',
            'Verfügbar, sobald diese Firewall ihre Protokolle an Raqib sendet.',
            'Disponible cuando este cortafuegos envíe sus registros a Raqib.',
            'Disponibile quando questo firewall invia i suoi log a Raqib.'],
        'z_confirm_stream' => ['Zenarmor sessions show the sites, names and services each person uses: personal ' .
            'data. Have the people concerned been informed, and is this processing recorded?',
            'Les sessions Zenarmor montrent les sites, noms et services utilisés par chaque personne : données ' .
                'personnelles. Les personnes concernées ont-elles été informées, et ce traitement est-il ' .
                'inscrit au registre ?',
            'Zenarmor-Sitzungen zeigen die Websites, Namen und Dienste jeder Person: personenbezogene Daten. ' .
                'Wurden die Betroffenen informiert und ist diese Verarbeitung im Verzeichnis eingetragen?',
            'Las sesiones de Zenarmor muestran los sitios, nombres y servicios que usa cada persona: datos ' .
                'personales. ¿Se ha informado a las personas afectadas y está este tratamiento en el registro?',
            'Le sessioni Zenarmor mostrano i siti, i nomi e i servizi usati da ogni persona: dati personali. Le ' .
                'persone interessate sono state informate e questo trattamento è nel registro?'],
        'rc_title' => ['Rule changes proposed by Kashef',
            'Changements de règles proposés par Kashef',
            'Von Kashef vorgeschlagene Regeländerungen',
            'Cambios de reglas propuestos por Kashef',
            'Modifiche delle regole proposte da Kashef'],
        'rc_intro' => ['Kashef only proposes to disable or delete rules its analysis found useless: never matching, ' .
                'redundant, or already disabled. Nothing changes until you tick a line and confirm. Each rule ' .
                'is checked again on this firewall first, and a copy of the configuration is taken; unless you ' .
                'confirm within {n} seconds that the firewall still works, the copy comes back by itself.',
            'Kashef propose seulement de désactiver ou de supprimer des règles que son analyse a trouvées ' .
                'inutiles : jamais atteintes, redondantes ou déjà désactivées. Rien ne change avant que vous ' .
                'cochiez une ligne et confirmiez. Chaque règle est d\'abord vérifiée à nouveau sur ce pare-feu, ' .
                'et une copie de la configuration est prise ; si vous ne confirmez pas dans les {n} secondes ' .
                'que le pare-feu fonctionne toujours, la copie revient d\'elle-même.',
            'Kashef schlägt nur vor, Regeln zu deaktivieren oder zu löschen, die seine Analyse als nutzlos ' .
                'erkannt hat: nie getroffen, redundant oder bereits deaktiviert. Nichts ändert sich, bevor Sie ' .
                'eine Zeile ankreuzen und bestätigen. Jede Regel wird zuerst auf dieser Firewall erneut ' .
                'geprüft, und eine Kopie der Konfiguration wird angelegt; wenn Sie nicht innerhalb von {n} ' .
                'Sekunden bestätigen, dass die Firewall noch funktioniert, wird die Kopie von selbst ' .
                'wiederhergestellt.',
            'Kashef solo propone desactivar o eliminar reglas que su análisis encontró inútiles: nunca ' .
                'alcanzadas, redundantes o ya desactivadas. Nada cambia hasta que marque una línea y confirme. ' .
                'Cada regla se comprueba de nuevo en este cortafuegos y se toma una copia de la configuración; ' .
                'si no confirma en {n} segundos que el cortafuegos sigue funcionando, la copia vuelve por sí ' .
                'sola.',
            'Kashef propone solo di disattivare o eliminare regole che la sua analisi ha trovato inutili: ' .
                'mai raggiunte, ridondanti o già disattivate. Nulla cambia finché non spunta una riga e ' .
                'conferma. Ogni regola viene prima ricontrollata su questo firewall e viene presa una copia ' .
                'della configurazione; se non conferma entro {n} secondi che il firewall funziona ancora, la ' .
                'copia torna da sola.'],
        'rc_fetch' => ['Fetch the proposed changes',
            'Récupérer les changements proposés',
            'Vorgeschlagene Änderungen abrufen',
            'Obtener los cambios propuestos',
            'Recupera le modifiche proposte'],
        'rc_none' => ['No rule change proposed by the last analysis.',
            'Aucun changement de règle proposé par la dernière analyse.',
            'Die letzte Analyse schlägt keine Regeländerung vor.',
            'El último análisis no propone ningún cambio de reglas.',
            'L\'ultima analisi non propone alcuna modifica delle regole.'],
        'rc_fetched' => ['Proposed by the analysis of {d}.',
            'Proposés par l\'analyse du {d}.',
            'Vorgeschlagen von der Analyse vom {d}.',
            'Propuestos por el análisis del {d}.',
            'Proposte dall\'analisi del {d}.'],
        'rc_col_rule' => ['Rule',
            'Règle',
            'Regel',
            'Regla',
            'Regola'],
        'rc_col_change' => ['Change',
            'Changement',
            'Änderung',
            'Cambio',
            'Modifica'],
        'rc_col_finding' => ['Finding',
            'Constat',
            'Befund',
            'Hallazgo',
            'Rilievo'],
        'rc_op_disable' => ['Disable',
            'Désactiver',
            'Deaktivieren',
            'Desactivar',
            'Disattivare'],
        'rc_op_delete' => ['Delete',
            'Supprimer',
            'Löschen',
            'Eliminar',
            'Eliminare'],
        'rc_why_shadowed' => ['never matches: an earlier rule decides first',
            'jamais atteinte : une règle précédente décide d\'abord',
            'nie getroffen: eine frühere Regel entscheidet zuerst',
            'nunca alcanzada: una regla anterior decide primero',
            'mai raggiunta: una regola precedente decide prima'],
        'rc_why_redundant' => ['redundant: a later rule decides the same',
            'redondante : une règle suivante décide la même chose',
            'redundant: eine spätere Regel entscheidet dasselbe',
            'redundante: una regla posterior decide lo mismo',
            'ridondante: una regola successiva decide lo stesso'],
        'rc_why_disabled' => ['already disabled',
            'déjà désactivée',
            'bereits deaktiviert',
            'ya desactivada',
            'già disattivata'],
        'rc_state_done' => ['Done already',
            'Déjà fait',
            'Bereits erledigt',
            'Ya hecho',
            'Già fatto'],
        'rc_state_gone' => ['The rule no longer exists',
            'La règle n\'existe plus',
            'Die Regel existiert nicht mehr',
            'La regla ya no existe',
            'La regola non esiste più'],
        'rc_state_changed' => ['The rule changed since the analysis: analyse again',
            'La règle a changé depuis l\'analyse : analysez à nouveau',
            'Die Regel hat sich seit der Analyse geändert: erneut analysieren',
            'La regla cambió desde el análisis: analice de nuevo',
            'La regola è cambiata dall\'analisi: analizzi di nuovo'],
        'rc_state_refused' => ['Active block rule: never removed from here, change it by hand after checking',
            'Règle de blocage active : jamais retirée d\'ici, modifiez-la à la main après vérification',
            'Aktive Sperrregel: wird hier nie entfernt, nach Prüfung von Hand ändern',
            'Regla de bloqueo activa: nunca se retira desde aquí, cámbiela a mano tras comprobarla',
            'Regola di blocco attiva: mai rimossa da qui, la modifichi a mano dopo la verifica'],
        'rc_state_special' => ['Rule that routes, limits or tags traffic: never changed from here, ' .
                'change it by hand after checking',
            'Règle qui route, limite ou marque le trafic : jamais modifiée d\'ici, modifiez-la à la main après ' .
                'vérification',
            'Regel, die Verkehr routet, begrenzt oder markiert: wird hier nie geändert, nach Prüfung von Hand ' .
                'ändern',
            'Regla que enruta, limita o marca el tráfico: nunca se cambia desde aquí, cámbiela a mano tras ' .
                'comprobarla',
            'Regola che instrada, limita o marca il traffico: mai modificata da qui, la modifichi a mano dopo la ' .
                'verifica'],
        'rc_state_behind' => ['Another pass rule on this interface routes, limits or tags: the traffic could fall to ' .
                'it, change by hand',
            'Une autre règle de passage de cette interface route, limite ou marque : le trafic pourrait y ' .
                'tomber, à la main',
            'Eine andere Durchlassregel dieser Schnittstelle routet, begrenzt oder markiert: der Verkehr ' .
                'könnte dort landen, von Hand',
            'Otra regla de paso de esta interfaz enruta, limita o marca: el tráfico podría caer en ella, ' .
                'a mano',
            'Un\'altra regola di passaggio di questa interfaccia instrada, limita o marca: il traffico potrebbe ' .
                'finirci, a mano'],
        'rc_apply' => ['Apply the ticked changes',
            'Appliquer les changements cochés',
            'Angekreuzte Änderungen anwenden',
            'Aplicar los cambios marcados',
            'Applica le modifiche spuntate'],
        'rc_ask' => ['These rules will be changed and the filter reloaded. A copy of the configuration is taken ' .
                'first; unless you confirm within {n} seconds, it is restored.',
            'Ces règles vont être modifiées et le filtre rechargé. Une copie de la configuration est prise ' .
                'd\'abord ; si vous ne confirmez pas dans les {n} secondes, elle est restaurée.',
            'Diese Regeln werden geändert und der Filter neu geladen. Zuerst wird eine Kopie der ' .
                'Konfiguration angelegt; ohne Bestätigung innerhalb von {n} Sekunden wird sie wiederhergestellt.',
            'Estas reglas se cambiarán y el filtro se recargará. Primero se toma una copia de la ' .
                'configuración; si no confirma en {n} segundos, se restaura.',
            'Queste regole saranno modificate e il filtro ricaricato. Prima viene presa una copia della ' .
                'configurazione; se non conferma entro {n} secondi, viene ripristinata.'],
        'rc_pending' => ['Changes applied. Check that the expected traffic still flows, then keep them. Without an ' .
                'answer, the configuration comes back in {n} s.',
            'Changements appliqués. Vérifiez que le trafic attendu passe toujours, puis gardez-les. Sans ' .
                'réponse, la configuration revient dans {n} s.',
            'Änderungen angewendet. Prüfen Sie, ob der erwartete Verkehr noch fließt, und behalten Sie sie ' .
                'dann. Ohne Antwort kehrt die Konfiguration in {n} s zurück.',
            'Cambios aplicados. Compruebe que el tráfico esperado sigue pasando y consérvelos. Sin ' .
                'respuesta, la configuración vuelve en {n} s.',
            'Modifiche applicate. Verifichi che il traffico atteso passi ancora, poi le mantenga. Senza ' .
                'risposta, la configurazione torna tra {n} s.'],
        'rc_keep' => ['Keep the changes',
            'Garder les changements',
            'Änderungen behalten',
            'Conservar los cambios',
            'Mantieni le modifiche'],
        'rc_rollback' => ['Roll back now',
            'Revenir en arrière maintenant',
            'Jetzt zurücksetzen',
            'Volver atrás ahora',
            'Torna indietro ora'],
        'rc_kept' => ['Changes kept. They can still be undone here.',
            'Changements gardés. Ils peuvent encore être annulés ici.',
            'Änderungen behalten. Sie können hier noch rückgängig gemacht werden.',
            'Cambios conservados. Aún pueden deshacerse aquí.',
            'Modifiche mantenute. Possono ancora essere annullate qui.'],
        'rc_rolledback' => ['The changes were rolled back: the copy taken before them was restored.',
            'Les changements ont été annulés : la copie prise avant eux a été restaurée.',
            'Die Änderungen wurden zurückgesetzt: die vorher angelegte Kopie wurde wiederhergestellt.',
            'Los cambios se revirtieron: se restauró la copia tomada antes.',
            'Le modifiche sono state annullate: è stata ripristinata la copia presa prima.'],
        'rc_undo' => ['Put back the rules changed here',
            'Remettre les règles modifiées ici',
            'Hier geänderte Regeln wiederherstellen',
            'Restaurar las reglas cambiadas aquí',
            'Ripristina le regole modificate qui'],
        'rc_undo_ask' => ['Put back every rule changed here, as it was (a copy of the configuration is taken first)?',
            'Remettre chaque règle modifiée ici telle qu\'elle était (une copie de la configuration est ' .
                'prise d\'abord) ?',
            'Jede hier geänderte Regel wie zuvor wiederherstellen (zuerst wird eine Kopie der Konfiguration ' .
                'angelegt)?',
            '¿Restaurar cada regla cambiada aquí tal como estaba (primero se toma una copia de la configuración)?',
            'Ripristinare ogni regola modificata qui com\'era (prima viene presa una copia della configurazione)?'],
        'rc_undone' => ['Rules put back.',
            'Règles remises.',
            'Regeln wiederhergestellt.',
            'Reglas restauradas.',
            'Regole ripristinate.'],
        'en_title' => ['Raqib enrolment',
            'Inscription à Raqib',
            'Raqib-Anmeldung',
            'Inscripción en Raqib',
            'Iscrizione a Raqib'],
        'en_intro' => [
            'Sends this firewall\'s logs to Raqib, the log service that goes with Kashef. The private key is made ' .
                'on this firewall and never leaves it: Raqib receives only a certificate request, sent with this ' .
                'firewall\'s Kashef key. An administrator at Raqib approves it after comparing the key fingerprint ' .
                'shown below; the certificate, Raqib\'s authority and the TLS syslog destination are then installed ' .
                'here.',
            'Envoie les journaux de ce pare-feu à Raqib, le service de journaux associé à Kashef. La clé privée ' .
                'est créée sur ce pare-feu et ne le quitte jamais : Raqib ne reçoit qu\'une demande de ' .
                'certificat, ' .
                'envoyée avec la clé Kashef de ce pare-feu. Un administrateur de Raqib l\'approuve après avoir ' .
                'comparé l\'empreinte de la clé affichée ci-dessous ; le certificat, l\'autorité de Raqib et la ' .
                'destination syslog TLS sont ensuite installés ici.',
            'Sendet die Protokolle dieser Firewall an Raqib, den Protokolldienst zu Kashef. Der private Schlüssel ' .
                'wird auf dieser Firewall erzeugt und verlässt sie nie: Raqib erhält nur eine Zertifikatsanfrage, ' .
                'gesendet mit dem Kashef-Schlüssel dieser Firewall. Ein Raqib-Administrator genehmigt sie, nachdem ' .
                'er ' .
                'den unten angezeigten Schlüssel-Fingerabdruck verglichen hat; danach werden Zertifikat, Raqibs ' .
                'Zertifizierungsstelle und das TLS-Syslog-Ziel hier eingerichtet.',
            'Envía los registros de este cortafuegos a Raqib, el servicio de registros asociado a Kashef. La ' .
                'clave privada se crea en este cortafuegos y nunca sale de él: Raqib solo recibe una solicitud de ' .
                'certificado, enviada con la clave Kashef de este cortafuegos. Un administrador de Raqib la aprueba ' .
                'tras comparar la huella de la clave mostrada abajo; después se instalan aquí el certificado, la ' .
                'autoridad de Raqib y el destino syslog TLS.',
            'Invia i log di questo firewall a Raqib, il servizio di log associato a Kashef. La chiave privata ' .
                'viene creata su questo firewall e non lo lascia mai: Raqib riceve solo una richiesta di ' .
                'certificato, ' .
                'inviata con la chiave Kashef di questo firewall. Un amministratore di Raqib la approva dopo aver ' .
                'confrontato l\'impronta della chiave mostrata qui sotto; poi qui vengono installati il certificato, ' .
                'l\'autorità di Raqib e la destinazione syslog TLS.'],
        'en_start' => ['Request the enrolment',
            'Demander l\'inscription',
            'Anmeldung anfragen',
            'Solicitar la inscripción',
            'Richiedere l\'iscrizione'],
        'en_check' => ['Check the request',
            'Vérifier la demande',
            'Anfrage prüfen',
            'Comprobar la solicitud',
            'Verificare la richiesta'],
        'en_forget' => ['Start again',
            'Recommencer',
            'Neu beginnen',
            'Empezar de nuevo',
            'Ricominciare'],
        'en_confirm' => [
            'Create a key on this firewall and send a certificate request to Raqib with this firewall\'s Kashef ' .
                'key?',
            'Créer une clé sur ce pare-feu et envoyer une demande de certificat à Raqib avec la clé Kashef de ce ' .
                'pare-feu ?',
            'Einen Schlüssel auf dieser Firewall erzeugen und mit ihrem Kashef-Schlüssel eine Zertifikatsanfrage ' .
                'an Raqib senden?',
            '¿Crear una clave en este cortafuegos y enviar a Raqib una solicitud de certificado con la clave ' .
                'Kashef de este cortafuegos?',
            'Creare una chiave su questo firewall e inviare a Raqib una richiesta di certificato con la chiave ' .
                'Kashef di questo firewall?'],
        'en_forget_confirm' => ['Forget this request and the key made for it? What is already installed stays.',
            'Oublier cette demande et la clé créée pour elle ? Ce qui est déjà installé reste.',
            'Diese Anfrage und den dafür erzeugten Schlüssel vergessen? Bereits Eingerichtetes bleibt.',
            '¿Olvidar esta solicitud y la clave creada para ella? Lo ya instalado se queda.',
            'Dimenticare questa richiesta e la chiave creata per essa? Ciò che è già installato resta.'],
        'en_cn' => ['Certificate name:',
            'Nom du certificat :',
            'Zertifikatsname:',
            'Nombre del certificado:',
            'Nome del certificato:'],
        'en_fp' => ['Key fingerprint (give it to Raqib\'s administrator):',
            'Empreinte de la clé (à communiquer à l\'administrateur de Raqib) :',
            'Schlüssel-Fingerabdruck (dem Raqib-Administrator nennen):',
            'Huella de la clave (comuníquela al administrador de Raqib):',
            'Impronta della chiave (da comunicare all\'amministratore di Raqib):'],
        'en_st_pending' => [
            'Waiting for Raqib\'s administrator to approve the request. This page checks again every minute.',
            'En attente de l\'approbation de l\'administrateur de Raqib. Cette page vérifie à nouveau chaque minute.',
            'Wartet auf die Genehmigung durch den Raqib-Administrator. Diese Seite prüft jede Minute erneut.',
            'Esperando la aprobación del administrador de Raqib. Esta página vuelve a comprobar cada minuto.',
            'In attesa dell\'approvazione dell\'amministratore di Raqib. Questa pagina ricontrolla ogni minuto.'],
        'en_st_approved' => ['Approved: Raqib is signing the certificate.',
            'Approuvée : Raqib signe le certificat.',
            'Genehmigt: Raqib signiert das Zertifikat.',
            'Aprobada: Raqib está firmando el certificado.',
            'Approvata: Raqib sta firmando il certificato.'],
        'en_st_signed' => ['Signed: installing.',
            'Signée : installation en cours.',
            'Signiert: wird eingerichtet.',
            'Firmada: instalando.',
            'Firmata: installazione in corso.'],
        'en_st_installed' => [
            'Installed: this firewall sends its logs to Raqib over TLS (System › Settings › Logging › Remote).',
            'Installée : ce pare-feu envoie ses journaux à Raqib en TLS (Système › Paramètres › ' .
            'Journalisation › ' .
                'Destinations distantes).',
            'Eingerichtet: diese Firewall sendet ihre Protokolle per TLS an Raqib (System › Einstellungen › ' .
                'Protokollierung › Remote).',
            'Instalada: este cortafuegos envía sus registros a Raqib por TLS (Sistema › Ajustes › Registro › ' .
            'Remoto).',
            'Installata: questo firewall invia i suoi log a Raqib via TLS (Sistema › Impostazioni › Logging › ' .
                'Remoto).'],
        'en_st_enrolled' => [
            'Already enrolled: this firewall sends its logs to Raqib over TLS with a certificate issued by Raqib.',
            'Déjà inscrit : ce pare-feu envoie ses journaux à Raqib en TLS avec un certificat émis par Raqib.',
            'Bereits angemeldet: diese Firewall sendet ihre Protokolle per TLS mit einem von Raqib ' .
                'ausgestellten Zertifikat an Raqib.',
            'Ya inscrito: este cortafuegos envía sus registros a Raqib por TLS con un certificado emitido por ' .
                'Raqib.',
            'Già iscritto: questo firewall invia i suoi log a Raqib via TLS con un certificato emesso da Raqib.'],
        'en_until' => ['Certificate valid until', 'Certificat valable jusqu\'au', 'Zertifikat gültig bis',
            'Certificado válido hasta', 'Certificato valido fino al'],
        'en_st_refused' => ['Refused by Raqib\'s administrator. Start again once you have spoken with them.',
            'Refusée par l\'administrateur de Raqib. Recommencez après avoir échangé avec lui.',
            'Vom Raqib-Administrator abgelehnt. Nach Rücksprache neu beginnen.',
            'Rechazada por el administrador de Raqib. Empiece de nuevo tras hablar con él.',
            'Rifiutata dall\'amministratore di Raqib. Ricominciare dopo averne parlato con lui.'],
        'en_st_install_failed' => [
            'The certificate was received but could not be installed; see the error above and the system log.',
            'Le certificat a été reçu mais n\'a pas pu être installé ; voir l\'erreur ci-dessus et le journal ' .
            'système.',
            'Das Zertifikat wurde empfangen, konnte aber nicht eingerichtet werden; siehe Fehler oben und ' .
                'Systemprotokoll.',
            'El certificado se recibió pero no pudo instalarse; vea el error de arriba y el registro del sistema.',
            'Il certificato è stato ricevuto ma non è stato possibile installarlo; vedere l\'errore sopra e il ' .
                'log di sistema.'],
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
