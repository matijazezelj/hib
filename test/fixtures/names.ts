/**
 * Labelled texts for measuring name detection (test/names-metrics.test.ts). Every person's name is marked ⟦like this⟧;
 * nothing else in the text is a person. All names are synthetic. Places, companies and products are left unmarked: they
 * aren't what this set measures, and a finding on them isn't counted either way unless it is labelled PERSON.
 *
 * Groups:
 *   cased     names written normally in prose (English, Croatian, German, Spanish, French)
 *   lower     chat typed in lowercase
 *   oddcase   ALL CAPS, names in headers and sign-offs, mixed casing
 *   scripts   Cyrillic, Greek, Arabic, Chinese, and Latin names with diacritics stripped
 *   clients   rows shaped like the clients.csv experiment: free-text notes with names, often lowercase
 *   logs      tickets, log lines, chat exports and SIEM messages with a name in the free text
 *   slugs     names inside file names, URLs and identifiers
 *   negative  no people at all, in the same shapes as the groups above (caps, lowercase, CSV rows, file names, logs,
 *             other scripts), so a fix that finds more names also shows what it wrongly finds
 *   limits    documented limits (PROGRESS.md): a bare first name, a username. Reported, not gated
 *
 * Ambiguous texts (a room or company named after a person) are left out: either answer could be called right.
 */
export interface NameCase {
  group: string;
  text: string; // with ⟦…⟧ around each person's name
}

const c = (group: string, ...texts: string[]): NameCase[] => texts.map((text) => ({ group, text }));

export const NAME_CASES: NameCase[] = [
  ...c(
    "cased",
    "Please ask ⟦Marija Horvat⟧ to review the quarterly access report before Friday.",
    "Yesterday ⟦Tomislav Jurić⟧ reset the VPN certificate for the Split office.",
    "The contract was signed by ⟦Elena Petrović⟧ on behalf of Podravka d.d.",
    "Can you check whether ⟦John Fitzgerald⟧ still has admin rights on the billing server?",
    "⟦Sarah O'Connor⟧ reported that her laptop was stolen at the airport.",
    "Forward the invoice to ⟦Ana-Marija Kovač⟧ and copy ⟦Dario Knežević⟧.",
    "According to ⟦Hans Müller⟧, the backup job failed three nights in a row.",
    "Der Antrag von ⟦Jürgen Schäfer⟧ wurde am Montag abgelehnt.",
    "Molim te pošalji izvještaj ⟦Ivani Babić⟧ do kraja tjedna.",
    "Sastanak s ⟦Lukom Novakom⟧ je pomaknut na četvrtak.",
    "La solicitud de ⟦María José García⟧ sigue pendiente de aprobación.",
    "Le dossier de ⟦François Dubois⟧ a été transmis au service juridique.",
    "We interviewed ⟦Priya Raman⟧ and ⟦Kwame Mensah⟧ for the SOC analyst role.",
    "Dr. ⟦Nikola Tesić⟧ approved the change request.",
    "The phishing mail impersonated ⟦Michael Chen⟧, our CFO.",
    "⟦Petra Lerner⟧ owns the firewall rules; ask her before changing them.",
    "After the incident, ⟦Filip Marić⟧ rotated every service account password.",
    "Mrs. ⟦Gordana Vidović⟧ called about the overdue payment.",
    "Razgovarao sam s ⟦Petrom Horvatom⟧ o novom ugovoru.",
    "Pozdravi ⟦Marka Jurića⟧ i reci mu da je server ponovo dostupan.",
    "Lozinku je resetirala ⟦Ivana Babić⟧, a odobrio ⟦Dario Knežević⟧.",
    "Hvala ⟦Tomislavu Kovaču⟧ na brzom odgovoru.",
  ),
  ...c(
    "lower",
    "can you check why ⟦luka novak⟧ can't log in from pula",
    "ask ⟦marija horvat⟧ if the export finished",
    "pls reset mfa for ⟦tomislav juric⟧, he lost his phone",
    "did ⟦sarah connor⟧ approve the firewall change or not",
    "i think ⟦ivana babic⟧ still has the old laptop",
    "send the logs to ⟦dario knezevic⟧ and ⟦elena petrovic⟧ when you can",
    "who gave ⟦john smith⟧ access to the hr share",
    "the account of ⟦maja kovacevic⟧ got locked again this morning",
    "met ⟦luka vuković⟧ at the graz conference, he wants a demo",
    "remind me to call ⟦petra lerner⟧ tomorrow about the renewal",
    "⟦filip maric⟧ says the backup is fine now",
    "check if ⟦hans muller⟧ is on the vpn right now",
  ),
  ...c(
    "oddcase",
    "URGENT: ACCOUNT FOR ⟦MARKO HORVAT⟧ DISABLED AFTER 5 FAILED LOGINS",
    "Regards,\n⟦Ivana Babić⟧\nSecurity Operations",
    "From: ⟦Tomislav Jurić⟧\nSubject: VPN outage\n\nThe tunnel to Zagreb dropped at 03:12.",
    "Assignee: ⟦dario Knežević⟧",
    "Reporter: ⟦ELENA PETROVIĆ⟧ | Priority: High",
    "cc ⟦Sarah connor⟧ on the next update",
    "Re: ACCESS REQUEST FROM ⟦IVANA BABIĆ⟧",
    "ALERT - LOGIN FROM NEW DEVICE FOR ⟦TOMISLAV JURIĆ⟧",
    "Status update: the account of ⟦PETRA LERNER⟧ is locked again.",
    "please ping ⟦Marko horvat⟧ about it",
    "did ⟦Elena petrović⟧ sign the form?",
    "met ⟦Dario knežević⟧ at the meetup yesterday",
  ),
  ...c(
    "scripts",
    "Заявку подал ⟦Иван Петров⟧ в понедельник.",
    "Извештај је послао ⟦Марко Јовановић⟧ јуче.",
    "Ο ⟦Γιώργος Παπαδόπουλος⟧ ζήτησε πρόσβαση στον διακομιστή.",
    "طلب ⟦محمد العلي⟧ إعادة تعيين كلمة المرور.",
    "⟦王伟⟧ 昨天重置了服务器密码。",
    "请联系⟦李娜⟧确认备份是否完成。",
    "⟦张晓明⟧负责防火墙规则的变更。",
    "أرسلت ⟦فاطمة الزهراء⟧ التقرير إلى الفريق.",
    "قام ⟦أحمد حسن⟧ بتعطيل الحساب بعد الحادث.",
    "Η ⟦Μαρία Κωνσταντίνου⟧ έστειλε την αναφορά χθες.",
    "Ο λογαριασμός του ⟦Νίκος Αλεξίου⟧ κλειδώθηκε.",
    "⟦Ольга Смирнова⟧ отправила отчёт вчера вечером.",
    "Пароль сбросил ⟦Дмитрий Козлов⟧.",
    "⟦Јелена Николић⟧ је одобрила захтев.",
    "Please add ⟦Ivana Babic⟧ and ⟦Tomislav Juric⟧ to the incident channel.",
    "The ticket from ⟦Dragan Đorđević⟧ is still open.",
    "⟦Zoë Brontë-Smythe⟧ asked for read access to the audit bucket.",
    "Escalated to ⟦Søren Kierkegaard-Holm⟧ in the Copenhagen office.",
    "Owner: ⟦Łukasz Wiśniewski⟧",
  ),
  ...c(
    "clients",
    "C000117,SMB,Zagreb,pro,129.00,\"met ⟦luka vuković⟧ at the graz conference\"",
    "C000118,Enterprise,Split,free,0.00,\"follow up with ⟦ana horvat⟧ next week\"",
    "C000119,SMB,Rijeka,pro,349.50,\"Called ⟦Marko Babić⟧ about the renewal\"",
    "C000120,Enterprise,Vienna,pro,1200.00,\"contact is ⟦petra muller⟧, prefers email\"",
    "C000121,SMB,Osijek,free,0.00,no notes",
    "C000122,SMB,Zadar,pro,89.90,\"⟦ivan kovac⟧ asked for an invoice in EUR\"",
    "C000123,Enterprise,Pula,pro,560.00,\"renewal blocked until ⟦maja juric⟧ signs\"",
    "C000124,SMB,Zagreb,free,0.00,\"churn risk; spoke to ⟦Dario Novak⟧\"",
  ),
  ...c(
    "logs",
    "2026-11-03T08:14:22Z WARN auth: repeated failures for user account belonging to ⟦Ivana Babić⟧ from 185.220.101.34",
    "ticket #3077649 - ⟦Petra Lerner⟧ - new contact form",
    "Alert: impossible travel for ⟦Tomislav Jurić⟧ (Zagreb -> São Paulo in 40 minutes)",
    "INC-2231 opened by ⟦Elena Petrović⟧: suspicious OAuth consent granted to 'MailSync Pro'",
    "msg=\"password changed by helpdesk on request of ⟦John Smith⟧\" outcome=success",
    "Slack export: ⟦Luka Novak⟧ shared a file in #finance at 14:02",
    "Teams call between ⟦Maja Kovačević⟧ and an external guest lasted 3h 12m",
  ),
  ...c(
    "slugs",
    "See attachment ⟦ivana_babic⟧_contract_2026.pdf for the signed copy.",
    "Uploaded to https://files.example.net/hr/⟦marko-horvat⟧-payslip-11.pdf",
    "The share \\\\fs01\\home\\⟦TomislavJuric⟧\\Documents is world-readable.",
    "Exported report: ⟦elena.petrovic⟧_q3_review.xlsx",
    "Found C:\\Shares\\HR\\⟦IvanaBabic⟧\\payslip-11.pdf on the file server.",
    "Copied \\\\nas01\\hr\\⟦MarkoHorvat⟧\\contract.docx to a USB stick.",
    "Profile at https://intranet.example.net/people/⟦ElenaPetrovic⟧/profile was edited.",
  ),
  ...c(
    "negative",
    "Restart the Redis cluster and check Grafana for latency spikes.",
    "The Zagreb office moves to the new building in March.",
    "Podravka d.d. renewed the enterprise plan for another year.",
    "Deploy the Kubernetes manifests with Helm after the Terraform plan is approved.",
    "Monday's change window starts at 22:00 CET.",
    "Customer Success flagged three accounts as churn risk.",
    "The Ericsson Nikola Tesla office in Split uses the guest VPN profile.",
    "Read the Security Policy, section Access Control, before onboarding.",
    "Microsoft Defender quarantined two files on the build server.",
    "Amazon Web Services billing went up 14 percent in October.",
    "Patch Tuesday fixed a privilege escalation in the Print Spooler.",
    "The Black Friday campaign needs extra capacity on the checkout service.",
    "Open Policy Agent rejected the deployment because of a missing label.",
    "can you check why the nightly export to s3 failed again",
    "Sales Director approval is required for discounts over 20 percent.",
    "Lisbon and Porto will share one on-call rotation from January.",
    "Jenkins, Ansible and Vault all run on the same management VLAN.",
    "Saint Petersburg and Santa Clara data centres both reported packet loss.",
    "Visa and Mastercard settlement files arrive at 06:00.",
    "Molim te provjeri zašto backup nije prošao.",
    "Hvala na brzom odgovoru, server je ponovo dostupan.",
    "URGENT: ACCOUNT FOR SVC BACKUP DISABLED AFTER 5 FAILED LOGINS",
    "CRITICAL: DISK FULL ON BUILD SERVER IN FRANKFURT",
    "REPORTER: SECURITY OPERATIONS | PRIORITY: HIGH",
    "Regards,\nSecurity Operations\nZagreb",
    "From: Service Desk\nSubject: VPN outage\n\nThe tunnel to Zagreb dropped at 03:12.",
    "Assignee: Platform Team",
    "WARNING: CERTIFICATE EXPIRES IN 3 DAYS FOR VPN GATEWAY",
    "SUBJECT: QUARTERLY ACCESS REVIEW FOR FINANCE TEAM",
    "ACTION REQUIRED: RESET YOUR PASSWORD BEFORE FRIDAY",
    "INCIDENT CLOSED BY SECURITY OPERATIONS CENTER IN ZAGREB",
    "NEW YORK AND SAN FRANCISCO OFFICES CLOSED FOR THE HOLIDAY",
    "cc Security on the next update",
    "ask Finance if the export finished",
    "the Zagreb office said the vpn is fine now",
    "check if Grafana shows the spike from last night",
    "cc security on the next update",
    "ask the finance team if the export finished",
    "pls reset mfa for the shared kiosk account",
    "the nightly job in split failed again, check the vpn",
    "C000125,SMB,Zagreb,pro,129.00,\"met them at the graz conference\"",
    "C000126,Enterprise,Split,free,0.00,\"follow up next week about pricing\"",
    "C000127,SMB,Rijeka,pro,349.50,\"Called about the renewal, no answer\"",
    "C000128,SMB,Zadar,pro,89.90,\"asked for an invoice in EUR\"",
    "See attachment annual_security_review_2026.pdf for the signed copy.",
    "Uploaded to https://files.example.net/hr/payroll-summary-11.pdf",
    "The share \\\\fs01\\home\\SharedFinance\\Documents is world-readable.",
    "Exported report: quarterly_access_review.xlsx",
    "Profile folder C:\\Users\\Public\\AppData\\LocalLow\\CrashDumps was cleaned.",
    "Restored from s3://backups/PostgresDump/NightlyRun-2026-11-30.tar.gz",
    "The share \\\\fs02\\projects\\NewYorkOffice\\BudgetPlanning is read-only.",
    "See docs/runbooks/ResetUserPassword.md before touching the HelpDesk queue.",
    "2026-11-03T08:14:22Z WARN auth: repeated failures for service account from 185.220.101.34",
    "Alert: impossible travel for a VPN user (Zagreb -> São Paulo in 40 minutes)",
    "Заявка на сброс пароля поступила в понедельник.",
    "服务器密码昨天已重置。",
    "طلب المستخدم إعادة تعيين كلمة المرور.",
  ),
  ...c(
    "limits",
    "Thanks ⟦Maja⟧!",
    "Hi ⟦Luka⟧, the report is attached.",
    "[09:41] <⟦marko.horvat⟧> anyone seen the alert from the dc01 box?",
  ),
];

export interface Labelled {
  group: string;
  text: string; // markers removed
  names: { start: number; end: number; value: string }[];
}

export function labelled(cases: NameCase[] = NAME_CASES): Labelled[] {
  return cases.map(({ group, text }) => {
    const names: Labelled["names"] = [];
    let out = "";
    for (const part of text.split(/(⟦[^⟧]*⟧)/)) {
      if (part.startsWith("⟦")) {
        const value = part.slice(1, -1);
        names.push({ start: out.length, end: out.length + value.length, value });
        out += value;
      } else out += part;
    }
    return { group, text: out, names };
  });
}
