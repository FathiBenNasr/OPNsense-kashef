<?php

/*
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
 * Texts of the plugin page in English, French and German, chosen from the GUI language (System > Settings >
 * General). Kept in the plugin: a third-party plugin's strings are not in the OPNsense translation catalogue.
 */
class Texts
{
    const LANGS = ['en' => 0, 'fr' => 1, 'de' => 2];
    const T = [
        'intro' => ['Kashef prepares a copy of this configuration with every secret removed (password hashes, pre-shared and private keys, API keys, OTP seeds, RADIUS, LDAP, SNMP and dynamic DNS secrets). Nothing is sent until you have read the copy below and confirmed.',
            'Kashef prépare une copie de cette configuration dont tous les secrets sont retirés (empreintes de mots de passe, clés pré-partagées et privées, clés d\'API, graines OTP, secrets RADIUS, LDAP, SNMP et DNS dynamique). Rien n\'est envoyé avant que vous ayez relu la copie ci-dessous et confirmé.',
            'Kashef erstellt eine Kopie dieser Konfiguration, aus der alle Geheimnisse entfernt sind (Passwort-Hashes, Pre-Shared- und private Schlüssel, API-Schlüssel, OTP-Seeds, RADIUS-, LDAP-, SNMP- und DynDNS-Geheimnisse). Nichts wird gesendet, bevor Sie die Kopie unten gelesen und bestätigt haben.'],
        'prepare' => ['Prepare the copy',
            'Préparer la copie',
            'Kopie vorbereiten'],
        'delete' => ['Delete the report',
            'Supprimer le rapport',
            'Bericht löschen'],
        'sha' => ['SHA-256 of the copy',
            'SHA-256 de la copie',
            'SHA-256 der Kopie'],
        'bytes' => ['bytes',
            'octets',
            'Bytes'],
        'removed' => ['Removed or replaced',
            'Retiré ou remplacé',
            'Entfernt oder ersetzt'],
        'reviewed' => ['I have reviewed this copy; send exactly this to the Kashef server.',
            'J\'ai relu cette copie ; envoyer exactement celle-ci au serveur Kashef.',
            'Ich habe diese Kopie geprüft; genau diese an den Kashef-Server senden.'],
        'send' => ['Send to Kashef',
            'Envoyer à Kashef',
            'An Kashef senden'],
        'analysis' => ['Analysis',
            'Analyse',
            'Analyse'],
        'score' => ['Score',
            'Note',
            'Bewertung'],
        'urgent' => ['urgent finding open',
            'constat urgent ouvert',
            'dringender Befund offen'],
        'download' => ['Download the report',
            'Télécharger le rapport',
            'Bericht herunterladen'],
        'deleted' => ['Deleted from the Kashef server and from this firewall.',
            'Supprimé du serveur Kashef et de ce pare-feu.',
            'Vom Kashef-Server und von dieser Firewall gelöscht.'],
        'save' => ['Save',
            'Enregistrer',
            'Speichern'],
        'key_title' => ['API key',
            'Clé d\'API',
            'API-Schlüssel'],
        'key_ok' => ['An API key is configured.',
            'Une clé d\'API est configurée.',
            'Ein API-Schlüssel ist eingerichtet.'],
        'key_none' => ['This firewall has no Kashef API key yet. Request a free one here: Kashef sends a confirmation link to the e-mail address below; once you have clicked it, the Kashef administrator approves the request by hand, and this page then saves the key by itself. The key never appears on screen or in an e-mail.',
            'Ce pare-feu n\'a pas encore de clé d\'API Kashef. Demandez-en une gratuitement ici : Kashef envoie un lien de confirmation à l\'adresse ci-dessous ; une fois ce lien cliqué, l\'administrateur de Kashef approuve la demande à la main, puis cette page enregistre la clé d\'elle-même. La clé n\'apparaît jamais à l\'écran ni dans un courriel.',
            'Diese Firewall hat noch keinen Kashef-API-Schlüssel. Fordern Sie hier kostenlos einen an: Kashef sendet einen Bestätigungslink an die unten stehende E-Mail-Adresse; nachdem Sie ihn angeklickt haben, genehmigt der Kashef-Administrator die Anfrage von Hand, und diese Seite speichert den Schlüssel anschließend selbst. Der Schlüssel erscheint nie auf dem Bildschirm oder in einer E-Mail.'],
        'email' => ['E-mail address',
            'Adresse électronique',
            'E-Mail-Adresse'],
        'email_help' => ['Prefilled with the e-mail address of the firewall administrator, when one is set.',
            'Préremplie avec l\'adresse de l\'administrateur du pare-feu, si elle est renseignée.',
            'Vorausgefüllt mit der E-Mail-Adresse des Firewall-Administrators, sofern hinterlegt.'],
        'name' => ['Your name',
            'Votre nom',
            'Ihr Name'],
        'org' => ['Organisation (optional)',
            'Organisation (facultatif)',
            'Organisation (optional)'],
        'consent' => ['I agree that Kashef keeps this address, name and organisation to manage the key.',
            'J\'accepte que Kashef conserve cette adresse, ce nom et cette organisation pour gérer la clé.',
            'Ich bin einverstanden, dass Kashef diese Adresse, diesen Namen und diese Organisation zur Verwaltung des Schlüssels speichert.'],
        'privacy' => ['Privacy notice',
            'Politique de confidentialité',
            'Datenschutzhinweis'],
        'request' => ['Request a key',
            'Demander une clé',
            'Schlüssel anfordern'],
        'check' => ['Check the request',
            'Vérifier la demande',
            'Anfrage prüfen'],
        'requested' => ['Request sent. Open the e-mail from Kashef and click the confirmation link (valid {h} hours). Once the request is approved, the key is saved here automatically; this page checks every minute while it is open.',
            'Demande envoyée. Ouvrez le courriel de Kashef et cliquez sur le lien de confirmation (valable {h} heures). Une fois la demande approuvée, la clé est enregistrée ici automatiquement ; cette page vérifie chaque minute tant qu\'elle est ouverte.',
            'Anfrage gesendet. Öffnen Sie die E-Mail von Kashef und klicken Sie auf den Bestätigungslink (gültig {h} Stunden). Sobald die Anfrage genehmigt ist, wird der Schlüssel hier automatisch gespeichert; diese Seite prüft jede Minute, solange sie geöffnet ist.'],
        'st_unverified' => ['waiting for your confirmation (link in the e-mail)',
            'en attente de votre confirmation (lien dans le courriel)',
            'wartet auf Ihre Bestätigung (Link in der E-Mail)'],
        'st_pending' => ['confirmed, waiting for the administrator\'s approval',
            'confirmée, en attente de l\'approbation de l\'administrateur',
            'bestätigt, wartet auf die Genehmigung durch den Administrator'],
        'st_issued' => ['key received and saved in the settings',
            'clé reçue et enregistrée dans les réglages',
            'Schlüssel empfangen und in den Einstellungen gespeichert'],
        'st_rejected' => ['request rejected',
            'demande refusée',
            'Anfrage abgelehnt'],
        'st_expired' => ['confirmation link expired: request a key again',
            'lien de confirmation expiré : redemandez une clé',
            'Bestätigungslink abgelaufen: Fordern Sie erneut einen Schlüssel an'],
        'st_claimed' => ['key already collected',
            'clé déjà récupérée',
            'Schlüssel bereits abgeholt'],
        'key_request' => ['Key request',
            'Demande de clé',
            'Schlüsselanfrage'],
        'err_rate_limited' => ['Too many requests from this address today: try again tomorrow.',
            'Trop de demandes depuis cette adresse aujourd\'hui : réessayez demain.',
            'Zu viele Anfragen von dieser Adresse heute: Versuchen Sie es morgen erneut.'],
        'err_mail_unavailable' => ['The Kashef server cannot send e-mail right now: try again later.',
            'Le serveur Kashef ne peut pas envoyer de courriel pour le moment : réessayez plus tard.',
            'Der Kashef-Server kann derzeit keine E-Mails senden: Versuchen Sie es später erneut.'],
        'err_busy' => ['Too many requests are waiting: try again in a few days.',
            'Trop de demandes en attente : réessayez dans quelques jours.',
            'Zu viele Anfragen warten: Versuchen Sie es in einigen Tagen erneut.'],
        'err_invalid_email' => ['This e-mail address is not valid.',
            'Cette adresse électronique n\'est pas valide.',
            'Diese E-Mail-Adresse ist ungültig.'],
        'f_server' => ['Kashef server',
            'Serveur Kashef',
            'Kashef-Server'],
        'f_server_help' => ['The Kashef server that analyses the copy (https only). A self-hosted Kashef server works the same way.',
            'Le serveur Kashef qui analyse la copie (https seulement). Un serveur Kashef auto-hébergé fonctionne de la même façon.',
            'Der Kashef-Server, der die Kopie analysiert (nur https). Ein selbst betriebener Kashef-Server funktioniert genauso.'],
        'f_apikey' => ['API key',
            'Clé d\'API',
            'API-Schlüssel'],
        'f_apikey_help' => ['Filled in automatically by the key request below, or paste a key received otherwise (starts with rs_).',
            'Remplie automatiquement par la demande de clé ci-dessous, ou collez une clé reçue autrement (commence par rs_).',
            'Wird durch die Schlüsselanfrage unten automatisch ausgefüllt, oder fügen Sie einen anderweitig erhaltenen Schlüssel ein (beginnt mit rs_).'],
        'f_language' => ['Report language',
            'Langue du rapport',
            'Berichtssprache'],
        'f_identity' => ['Pseudonymise names',
            'Pseudonymiser les noms',
            'Namen pseudonymisieren'],
        'f_identity_help' => ['Replace host, domain and user names, e-mail and contact fields and MAC addresses by consistent pseudonyms. The findings do not change.',
            'Remplacer les noms d\'hôte, de domaine et d\'utilisateur, les champs de courriel et de contact et les adresses MAC par des pseudonymes cohérents. Les constats ne changent pas.',
            'Host-, Domänen- und Benutzernamen, E-Mail- und Kontaktfelder sowie MAC-Adressen durch einheitliche Pseudonyme ersetzen. Die Befunde ändern sich nicht.'],
        'f_descriptions' => ['Pseudonymise descriptions',
            'Pseudonymiser les descriptions',
            'Beschreibungen pseudonymisieren'],
        'f_descriptions_help' => ['Also replace rule and object descriptions (the report becomes harder to read).',
            'Remplacer aussi les descriptions des règles et des objets (le rapport devient plus difficile à lire).',
            'Auch Regel- und Objektbeschreibungen ersetzen (der Bericht wird schwerer lesbar).'],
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
