# Network Traffic Manager for Windows

## Specifica tecnica e architetturale — Enterprise Edition

| Campo | Valore |
|---|---|
| Versione documento | 0.1.0 — proposta iniziale |
| Data | 19 novembre 2026 |
| Stato | Draft / da validare con IT e sicurezza |
| Piattaforma | Windows 11 x64; altre versioni supportate da verificare |
| Ambiente | Active Directory Domain Services dell'azienda X |
| VPN | Ivanti Secure Access Client (ISAC), gestita dall'azienda Y |
| Destinatari | Sviluppatori, amministratori di dominio, network engineer, security officer |

> **Vincolo fondamentale:** il prodotto opera esclusivamente entro le eccezioni di rete autorizzate. Non modifica Ivanti, le sue policy, i suoi filtri o i meccanismi di enforcement. La possibilità tecnica di raggiungere una destinazione non costituisce autorizzazione al suo utilizzo. La navigazione fuori tunnel deve essere compatibile con gli accordi X/Y e approvata dai responsabili competenti.

## Indice

1. [Contesto e obiettivi](#1-contesto-e-obiettivi)
2. [Fattibilità e vincoli](#2-fattibilità-e-vincoli)
3. [Strategia di implementazione](#3-strategia-di-implementazione)
4. [Architettura del sistema](#4-architettura-del-sistema)
5. [Stack tecnologico](#5-stack-tecnologico)
6. [Requisiti funzionali](#6-requisiti-funzionali)
7. [Motore di diagnostica e routing](#7-motore-di-diagnostica-e-routing)
8. [Proxy e separazione applicativa](#8-proxy-e-separazione-applicativa)
9. [Policy e configurazione](#9-policy-e-configurazione)
10. [Servizio, IPC e privilegi](#10-servizio-ipc-e-privilegi)
11. [Interfaccia utente](#11-interfaccia-utente)
12. [DNS, IPv6 e casi limite](#12-dns-ipv6-e-casi-limite)
13. [Sicurezza e privacy](#13-sicurezza-e-privacy)
14. [Distribuzione Active Directory](#14-distribuzione-active-directory)
15. [Logging e requisiti non funzionali](#15-logging-e-requisiti-non-funzionali)
16. [Struttura del repository](#16-struttura-del-repository)
17. [Collaudo e criteri di accettazione](#17-collaudo-e-criteri-di-accettazione)
18. [Roadmap e deliverable](#18-roadmap-e-deliverable)
19. [Questioni aperte e decisioni](#19-questioni-aperte-e-decisioni)
20. [Riferimenti tecnici](#20-riferimenti-tecnici)

---

## 1. Contesto e obiettivi

### 1.1 Scenario AS-IS

- Azienda **X**: proprietaria e amministratrice dei PC, della rete locale e del dominio AD.
- Azienda **Y**: gestore dell'infrastruttura VPN e dei servizi remoti necessari alla collaborazione.
- I dipendenti X accedono ai PC con account standard di dominio; non sono amministratori locali.
- Ivanti stabilisce un tunnel full tunnel verso Y. Secondo quanto riportato, l'accesso a molti servizi Internet viene negato dal perimetro Y, mentre le applicazioni di posta e i servizi Y necessari restano raggiungibili.
- Uno script esistente consente l'accesso a un insieme limitato di IP locali X. Il codice non è ancora disponibile per revisione; non è noto se sfrutti eccezioni ufficiali già previste dal profilo VPN.
- Alcuni siti X, pur raggiungibili, non funzionano completamente perché caricano risorse pubbliche (API, CDN, login federato, ecc.).

```mermaid
flowchart TD
    U[Dipendente X - PC Windows AD] --> V[Ivanti full tunnel]
    V --> Y[Servizi interni Y]
    V --> F[Firewall / egress Y]
    F --> A[Servizi pubblici consentiti]
    F --> B[Altri servizi pubblici negati]
    U -. Eccezioni locali da verificare .-> X[Servizi interni X]
```

### 1.2 Scenario TO-BE

Obiettivo funzionale: preservare l'operatività Y, rendendo disponibili i servizi X e, ove autorizzato, la navigazione pubblica tramite il perimetro X. Non è richiesto che il dipendente installi software, cambi rotte, conosca indirizzi IP o abbia privilegi elevati.

| Classe di traffico | Comportamento desiderato |
|---|---|
| Applicazioni e servizi Y | Tunnel Ivanti invariato |
| Servizi locali X espressamente approvati | Percorso locale consentito |
| Browser X dedicato | Proxy aziendale X, solo se approvato e raggiungibile |
| Browser Y e posta | Configurazione preesistente invariata |
| Processi non classificati | Configurazione nativa Windows/Ivanti, nessuna eccezione introdotta |
| Destinazioni sensibili, sconosciute o sovrapposte | Nessuna nuova eccezione; segnalazione all'IT se in conflitto |

Il termine **split tunneling applicativo** identifica un obiettivo architetturale; una configurazione proxy limitata al browser non equivale a uno split tunnel IP universale. Una rotta statica, invece, si applica all'intero host e non può essere riservata a un singolo processo.

### 1.3 Fuori perimetro

- Disabilitazione o alterazione di Ivanti, EDR, firewall, kill switch, Route Monitor, Traffic Enforcement o criteri imposti da Y.
- Ripristino ripetuto di rotte rimosse dalla VPN; sostituzione delle default route o modifica delle metriche della VPN.
- Proxy occulti, tunnel non approvati, forwarding tra X e Y, sostituzione delle configurazioni DNS di Y.
- Controllo remoto arbitrario del PC, ispezione del contenuto del traffico, raccolta di credenziali.
- Driver kernel nella prima release; supporto universale a qualsiasi applicazione nel MVP.

## 2. Fattibilità e vincoli

Ivanti documenta configurazioni lato VPN che controllano split tunneling, priorità delle rotte, monitoraggio e applicazione delle regole firewall [R1–R3]. Devono essere verificate la versione effettiva del client, quella del gateway e le policy della sessione utilizzata dai dipendenti.

| Situazione rilevata | Esito progettuale |
|---|---|
| Eccezioni locali ufficialmente consentite | Diagnostica; gestione delle sole eccezioni autorizzate, se necessaria |
| Rete locale raggiungibile ma proxy non autorizzato | Nessuna navigazione tramite proxy; richiesta di approvazione |
| Proxy X espressamente autorizzato e raggiungibile | Possibile pilota browser dedicato |
| Rotte locali rimosse o sessione terminata al cambio delle rotte | Stop delle modifiche; escalation a X/Y |
| Traffic Enforcement blocca il traffico locale | Nessuna soluzione endpoint supportata senza modifica o eccezione autorizzata |
| La VPN non concede alcuna eccezione | Valutare ambienti separati o VDI approvati, oppure accesso pubblicato da Y |
| Sovrapposizione degli indirizzi X/Y | Richiedere soluzione di rete/DNS concordata; nessuna modifica automatica |

Il controllo amministrativo del PC da parte di X non conferisce il diritto di modificare la sicurezza di Y. Nessuna GPO, modifica di metriche o regola Windows Firewall può garantire da sola lo split tunneling in presenza di enforcement VPN. WFP non è un rimedio a tale vincolo.

**Gate G0:** autorizzazione scritta, elenco delle eccezioni, PC pilota e verifica compatibilità con Y prima di attivare qualsiasi operazione che modifichi il percorso del traffico. È possibile sviluppare e distribuire la diagnostica in sola lettura prima di G0, previa approvazione IT X.

## 3. Strategia di implementazione

| Opzione | Copertura | Privilegi di esecuzione | Decisione |
|---|---|---|---|
| Diagnostica passiva | Inventario, route, DNS, test mirati | Standard ove disponibile; servizio solo per dati protetti | MVP obbligatorio |
| Rotte autorizzate per destinazione | Tutti i processi verso gli IP approvati | Servizio elevato preinstallato | MVP opzionale dopo G0 |
| Proxy HTTP(S) dedicato a Edge | Traffico web supportato dal browser | Configurazione GPO; nessun admin utente | Pilota preferito se permesso |
| Split nativo Ivanti / per-app supportato | Dipende da prodotto, licenza e profilo | Amministratore VPN Y | Opzione preferenziale a regime |
| WFP + motore di redirect | Flussi selezionati per applicazione | Driver e servizio privilegiato | Studio futuro, non MVP |
| VDI/ambienti di lavoro distinti | Separazione per ambiente | Infrastruttura IT | Alternativa se non esistono eccezioni |

**Decisione proposta:** costruire un agente diagnostico e un gestore di eccezioni approvate; utilizzare le policy native di Edge e un proxy X dedicato quando possibile, senza implementare da subito un motore di intercettazione generale del traffico.

Non è necessario sviluppare un proxy custom per il primo rilascio. Se le funzionalità richieste sono interamente realizzabili via GPO e Squid, il prodotto può limitarsi a diagnostica, reporting e supporto operativo.

## 4. Architettura del sistema

```mermaid
flowchart TD
    AD[AD / GPO X] --> P[Policy locale protetta]
    A[UI WPF - utente standard] -->|Named Pipe locale| S[Windows Service]
    P --> S
    S --> D[VPN Detector + Network Inventory]
    S --> E[Policy Engine]
    E --> R[Approved Route Manager]
    E --> H[Health Monitor]
    D --> W[API Windows Networking]
    R --> W
    H --> W
    S --> L[Windows Event Log]
    AD --> B[Policy Edge dedicata]
    B --> PX[Proxy X autorizzato]
    PX --> IX[Servizi X e Internet secondo ACL]
    Y[Applicazioni Y] --> V[Ivanti VPN invariata]
    V --> SY[Servizi Y]
```

| Componente | Responsabilità | Confini |
|---|---|---|
| UI | Stato, diagnostica, esportazione | Nessuna modifica di rete diretta |
| Windows Service | Orchestrazione privilegiata | Nessun comando arbitrario da UI |
| Network Inventory | Interfacce, IP, route, gateway, DNS | Read-only |
| VPN Detector | Stato Ivanti e grado di confidenza | Nessuna dipendenza obbligatoria da processi o nomi non documentati |
| Policy Engine | Validazione, decisione, stato desiderato | Configurazione protetta IT |
| Route Manager | Eccezioni approvate, ownership, rollback | Nessuna default route, nessuna route VPN |
| Health Monitor | Test autorizzati e indicatori | Non altera i filtri VPN |
| Proxy Config Inspector | Verifica policy Edge | Il proxy viene configurato da GPO, non dalla UI |
| Event Logger | Audit tecnico e sicurezza | Dati minimizzati |
| Installer MSI | Installazione, aggiornamento, rimozione | Azioni amministrative X |

### 4.1 Stati del servizio

`Starting`, `Monitoring`, `AwaitingApproval`, `Applying`, `Healthy`, `Degraded`, `Blocked`, `RollingBack`, `Stopped`.

- All'avvio, leggere policy, inventario e journal; nessuna modifica prima della validazione.
- Se policy assente, scaduta, non valida o kill switch attivo: `Monitoring`/`Blocked`, rimuovere soltanto eventuali proprie eccezioni revocate, senza alterare route altrui.
- Se l'accesso è negato o la VPN rimuove una propria eccezione dell'agente: `Blocked`, registrare conflitto, non riprovare automaticamente nella medesima sessione.
- Su cambi rete o VPN: rivalutare inventario e compatibilità; eseguire rollback delle operazioni non più valide. Una nuova applicazione richiede policy valida e condizioni di rete autorizzate.

## 5. Stack tecnologico

| Categoria | Tecnologia proposta |
|---|---|
| Linguaggio | C# con nullable reference types e analizzatori statici |
| Runtime | .NET 10 LTS (verificare supporto OS e patch aziendali) |
| UI | WPF + MVVM, target `net10.0-windows` |
| Servizio | .NET Worker Service + integrazione Windows Service |
| Networking | IP Helper API Windows (P/Invoke), API gestite .NET; PowerShell solo diagnostica/prototipo |
| IPC | Named Pipes locali, ACL Windows, JSON con schema versionato |
| Configurazione | JSON protetto / chiavi HKLM distribuite via GPO |
| Logging | Windows Event Log + file JSONL opzionale a rotazione |
| Installer | MSI per-machine, WiX Toolset (versione supportata da selezionare), firma Authenticode |
| Test | xUnit, test di integrazione Windows/VM, simulazione policy e route |
| CI/CD | Pipeline aziendale, build riproducibile per quanto possibile, pacchetti firmati, SBOM |
| WFP futuro | C/C++ + Windows SDK/WDK, firma driver e validazione separata |

MVP senza driver custom, senza dipendenze da servizi cloud esterni e senza PowerShell con ExecutionPolicy disabilitata. Target Windows 11 x64 in release supportate con Ivanti; Windows 10 LTSC, ARM64 e Windows Server sono fuori dal supporto iniziale fino a verifica esplicita. Proposta iniziale di pubblicazione self-contained x64: IT deve accettare le dimensioni del pacchetto e garantire aggiornamenti del runtime incorporato.

## 6. Requisiti funzionali

Legenda: **M** = obbligatorio MVP; **O** = opzionale, subordinato a G0; **F** = futuro.

| ID | Priorità | Requisito e risultato atteso |
|---|---|---|
| FR-01 | M | Inventariare interfacce fisiche/virtuali, indirizzi, prefissi, gateway, metriche, DNS e route IPv4/IPv6. |
| FR-02 | M | Rilevare la VPN come Connessa/Disconnessa/Sconosciuta, con evidenze e confidenza. |
| FR-03 | M | Acquisire snapshot prima/dopo VPN e mostrare differenze. |
| FR-04 | M | Calcolare o interrogare la route prescelta da Windows verso una destinazione autorizzata. |
| FR-05 | M | Eseguire test DNS/TCP/HTTPS mirati e distinguere sintomi da cause accertate. |
| FR-06 | M | Validare configurazione e policy, segnalare conflitti e mancanza di autorizzazione. |
| FR-07 | O | Integrare le sole operazioni autorizzate dello script revisionato e gestire eccezioni di routing. |
| FR-08 | O | Tracciare ownership e rollback di ogni route introdotta dall'agente. |
| FR-09 | M | Rilevare cambi rete, DHCP, sleep/resume, riconnessione VPN. |
| FR-10 | M | Bloccare le modifiche in caso di conflitto, rimozione da Ivanti o policy non valida. |
| FR-11 | M | Separare privilegi del servizio e UI; l'utente non può cambiare le regole. |
| FR-12 | O | Supportare verifica del browser aziendale X configurato via GPO e della connettività proxy. |
| FR-13 | M | Mostrare stato, anomalie, esito test e versione policy; esportazione diagnostica sanitizzata. |
| FR-14 | M | Installazione/disinstallazione centralizzata, aggiornamento e kill switch amministrativo. |
| FR-15 | M | Modalità `DiagnosticsOnly` predefinita; preview delle azioni senza applicarle. |
| FR-16 | F | Policy di traffico per applicazione supportate nativamente o con motore dedicato, previa approvazione. |
| FR-17 | M | Nessuna alterazione della connessione Y, dei suoi DNS, firewall o route. |

## 7. Motore di diagnostica e routing

### 7.1 Inventario

Usare GUID/LUID dell'interfaccia come identità dove disponibile; l'IfIndex può cambiare. Associare nome, descrizione driver, tipologia, stato, indirizzo, prefisso, gateway, metriche e DNS. Non assumere che «Ethernet» o «Ivanti» nel nome identifichino in maniera affidabile la rete.

API candidate [R6–R8]: `GetAdaptersAddresses`, `GetIpForwardTable2`, `GetBestRoute2`, `NotifyRouteChange2`, `NotifyIpInterfaceChange`, `NotifyUnicastIpAddressChange`, `CreateIpForwardEntry2`, `DeleteIpForwardEntry2`. Le ultime due sono riservate al componente abilitato dopo G0. Verificare marshaling, famiglia IP, scope e codici Win32; testare x64.

Diagnostica di riferimento (sola lettura; output da trattare come dati aziendali):

```powershell
Get-NetAdapter -IncludeHidden
Get-NetIPConfiguration
Get-NetIPInterface
Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore
Get-NetRoute -AddressFamily IPv6 -PolicyStore ActiveStore
Get-DnsClientServerAddress
Get-DnsClientNrptPolicy -Effective
route print
# Sostituire con una destinazione di test approvata da IT:
# Find-NetRoute -RemoteIPAddress <IP_APPROVATO>
# Test-NetConnection -ComputerName <HOST_APPROVATO> -Port 443
```

Raccogliere due snapshot sul medesimo dispositivo e rete, prima e dopo la VPN. Identificare differenze in route, metriche, DNS, IPv6 e indirizzi. Un buon esito di `Find-NetRoute` non prova che firewall, proxy o VPN consentano il flusso. Un timeout non attribuisce con certezza la causa a Ivanti. I test in servizio (Session 0) e in contesto utente possono produrre risultati differenti; usare il contesto appropriato e indicarlo nel report.

### 7.2 Rilevamento VPN

Combinare interfacce note definite dall'IT, caratteristiche di routing e segnali vendor supportati, se disponibili. Non leggere file privati o manipolare API non documentate. Uno stato `Unknown` impedisce nuove modifiche; un nome di processo o una singola default route non dimostrano che il tunnel sia attivo.

### 7.3 Gestione delle eccezioni autorizzate

Windows sceglie generalmente la route usando il prefisso più specifico, poi la metrica effettiva (route + interfaccia) tra candidati equivalenti; esistono ulteriori condizioni, compartment e policy di filtering. Non utilizzare tale comportamento per contrastare una policy VPN.

Requisiti del componente:

- Allowlist amministrativa esplicita di CIDR/host; vietati prefissi catch-all, default route, estensioni automatiche e destinazioni Y.
- Confermare l'identità della rete X tramite profilo di dominio autenticato e ulteriori condizioni IT; SSID o nome scheda da soli non bastano.
- Rifiutare sovrapposizioni con prefissi Y dichiarati, conflitti di proprietà, gateway o interfacce non validi.
- Operare su route effimere, senza persistenza permanente nel MVP. In prototipo PowerShell è disponibile `ActiveStore`; in produzione verificare la semantica delle API native.
- Mai modificare route preesistenti, route con origine Ivanti, default route o metriche di sistema.
- Se una route equivalente esiste già, registrarla come preesistente (non owned); non rimuoverla in rollback.
- Se il profilo VPN nega o rimuove una route dell'agente, sospendere qualsiasi tentativo di ripristino automatico e richiedere intervento IT.

### 7.4 Transazioni e rollback

1. Validazione policy, approvazione, snapshot e precondizioni.
2. Piano differenziale in memoria (`Preview`); nessun cambiamento se `DiagnosticsOnly`.
3. Journal di intenti protetto prima di qualsiasi scrittura, lock singolo del servizio.
4. Applicazione delle sole operazioni autorizzate, registrazione della chiave di route e risultato API.
5. Verifica post-operazione delle route e delle sonde X/Y autorizzate.
6. Se fallisce un controllo, rollback delle operazioni proprie nel batch in ordine inverso; preservare esattamente lo stato altrui.
7. Su crash, riprendere dal journal. Se l'ownership è ambigua (es. route ricreata da terzi), non eliminare alla cieca: stato `Degraded` e intervento amministrativo.

Non esistendo una transazione OS atomica per l'intera tabella, il rollback è compensativo e best effort; eventuali alterazioni esterne concorrenti sono parte del modello di errore. Il journal salva ID policy, generazione rete/VPN, interfaccia, prefisso, next hop, metriche, stato precedente, timestamp e operation ID. La proprietà non è dimostrabile dal solo fatto che una route abbia la stessa chiave.

## 8. Proxy e separazione applicativa

### 8.1 Architettura web proposta

Solo dopo approvazione X/Y e verifica di raggiungibilità, predisporre un proxy esplicito dedicato alla popolazione pilota. Il proxy deve risiedere in una zona X amministrata, non sulla rete Y e non su ciascun PC. Il suo egress è controllato dalle policy di X e dalle condizioni concordate con Y.

```mermaid
flowchart LR
    E[Edge - ambiente X] -->|Proxy esplicito autorizzato| P[Forward proxy X]
    P --> A[ACL / autenticazione / egress X]
    A --> X[Servizi X]
    A --> I[Internet approvato]
    C[Browser Y / Outlook / gestionali] --> V[Ivanti]
    V --> Y[Servizi Y]
```

- Distribuire `ProxySettings` tramite ADMX Edge, con ambito computer/utente pilota. Se si adotta tale policy aggregata, non configurare contestualmente policy proxy legacy in conflitto [R4].
- Inizialmente preferire un proxy esplicito dedicato a tutte le richieste web dell'ambiente X, con autorizzazioni centralizzate. Valutare PAC solo per requisiti documentati e senza fallback diretto non autorizzato.
- Non modificare WinHTTP o il proxy globale Windows. Un altro browser può mantenere la configurazione preesistente se le policy esistenti lo permettono.
- Una GPO Edge può interessare tutte le finestre/profili pertinenti; non assumere che due profili Edge separino automaticamente il traffico. Selezionare un browser X distinto dal browser Y oppure una configurazione gestita supportata e testata.
- Verificare policy effettive con `edge://policy` e assenza di conflitti con GPO già applicate. La UI dell'agente si limita a fornire lo stato.

### 8.2 Specifiche del proxy X

| Area | Requisito |
|---|---|
| Software | Squid o proxy enterprise equivalente, versione supportata e patchata |
| Deployment | VM/servizio dedicato al pilota, separato dall'eventuale proxy di produzione |
| Ingresso | Solo reti e dispositivi autorizzati; autenticazione forte secondo policy X, non basata solo su IP |
| Egress | Firewall e ACL esplicite per servizi X/pubblici approvati, nessun accesso alla rete Y tramite proxy |
| Autenticazione | Valutare Kerberos/Negotiate, SPN, compatibilità AD; evitare credenziali in chiaro nei log o nei file di configurazione |
| HTTPS | CONNECT verso porte e destinazioni consentite; TLS end-to-end per default; nessun SSL bump nel MVP |
| SSRF/rebinding | Negare reti sensibili, loopback, link-local, endpoint di metadata e destinazioni non approvate anche dopo risoluzione DNS; verificare IPv4 e IPv6 |
| DNS | Resolver aziendale X e controlli sulle risposte; nessun forwarding indiscriminato verso Y |
| Disponibilità | Monitoraggio, timeout, capacity planning; fallback solo verso un secondo proxy X approvato |
| Audit | Eventi di accesso/negazione, retention e accesso conformi alle policy; no contenuti HTTP |

Riferimenti Squid [R11–R13]. Il file di configurazione definitivo del proxy dipende dalle reti, domini, regole di autenticazione ed egress effettivamente approvati. Non è previsto un proxy aperto o un relay generico.

### 8.3 Dipendenze pubbliche dei siti interni

Analizzare le richieste effettive del sito X su un PC pilota tramite browser DevTools e, se consentito, un HAR sanitizzato. Classificare il sito principale, API, IdP, CDN, immagini/script, WebSocket, callback OAuth e servizi di certificazione. Non conservare cookie, token o parametri sensibili. Definire allowlist e controlli per le dipendenze lecite; se una dipendenza resta vietata, correggere l'applicazione X, valutare una pubblicazione autorizzata o chiedere un'eccezione formale.

### 8.4 Limiti del proxy e split per processo futuro

Il proxy browser non intercetta automaticamente UDP, QUIC/HTTP3, WebRTC, DoH, servizi Windows, risoluzione preliminare dei nomi o processi ausiliari. Testare i comportamenti e, dove necessario e autorizzato, governarli con policy browser ufficiali [R5]. Verificare anche SSO Kerberos/NTLM, proxy authentication, WebSocket, WebView2 e TLS/mTLS. Non presumere che Outlook classico, nuovo Outlook o altre applicazioni abbiano lo stesso stack.

Per un vero split per processo, valutare prima le funzionalità supportate dalle versioni/licenze Ivanti [R15]. Un eventuale modulo WFP richiede analisi separata di identità applicativa, flussi TCP/UDP, DNS, IPv6, processi figli, routing effettivo, loop detection, compatibilità con filtri preesistenti, firma driver, Secure Boot/HVCI, Driver Verifier e manutenzione [R14]. WFP permette classificazione e redirect in determinati layer ALE, ma non garantisce l'uscita da una VPN né sostituisce l'autorizzazione della policy. Nessun componente WFP attivo previsto in questa release.

## 9. Policy e configurazione

### 9.1 Schema logico

Esempio di configurazione **non operativa**, priva di destinazioni approvate. I valori e nomi seguenti sono illustrativi e non descrivono l'infrastruttura reale.

```json
{
  "schemaVersion": 1,
  "policyId": "ntm-x-pilot",
  "revision": 1,
  "mode": "DiagnosticsOnly",
  "killSwitch": true,
  "authorization": {
    "reference": null,
    "validUntilUtc": null,
    "approvedCapabilities": []
  },
  "network": {
    "requireAuthenticatedDomainNetwork": true,
    "allowedNetworkProfiles": [],
    "approvedInterfaceIds": [],
    "protectedPrefixes": [],
    "routeExceptions": []
  },
  "vpn": {
    "vendor": "Ivanti",
    "requireKnownStateForChanges": true,
    "stopOnConflict": true
  },
  "browser": {
    "managedByGpo": true,
    "proxyExpected": false,
    "approvedProxyEndpoint": null
  },
  "health": {
    "probeIntervalSeconds": 60,
    "probeTimeoutSeconds": 5,
    "targets": []
  },
  "logging": {
    "level": "Information",
    "retentionDays": 30,
    "maxLocalLogMiB": 50
  }
}
```

### 9.2 Regole di validazione

- Modalità ammesse: `DiagnosticsOnly`, `ApprovedRoutes`. Il pilota proxy è indipendente e gestito con propria GPO; non è un effetto collaterale della modalità del servizio.
- Ogni route autorizzata richiede ID, CIDR canonico, scope, vincolo rete/interfaccia, periodo di validità e riferimento di approvazione; una route non contiene una policy per processo.
- Ogni sonda identifica target approvato, protocollo/porta, contesto di esecuzione e risultato atteso; non accetta destinazioni arbitrarie dalla UI.
- `killSwitch: true` inibisce le operazioni attive dell'agente; non altera policy Ivanti e non rimuove autonomamente la GPO proxy. La revoca proxy richiede il processo IT separato descritto al §14.
- Revisione crescente; vietati downgrade non autorizzati, valori sconosciuti per campi critici, CIDR invalidi, route universali ed eccezioni sovrapposte a reti protette.
- Rifiutare configurazioni attive prive della documentazione autorizzativa, della mappa dei prefissi protetti X/Y o della finestra di validità. La sola presenza del riferimento non prova l'approvazione: verificare il processo amministrativo e l'integrità della policy.
- Lettura da posizione protetta con ACL; sostituzione atomica del file; valutare firma digitale detached con trust store aziendale per difesa aggiuntiva. Gestire scadenze anche in assenza di collegamento AD.

### 9.3 Precedenze

1. Vincoli VPN/EDR/Windows e policy di sicurezza esistenti: mai sovrascritti.
2. Kill switch, revoca o scadenza applicativa.
3. GPO/policy amministrativa valida e approvazioni.
4. Modalità diagnostica e configurazione di default.
5. Preferenze utente limitate alla UI (nessun effetto sulla rete).

La firma della policy, i certificati e l'eventuale pinning devono essere gestiti da IT X con rotazione e recovery documentati. Nessuna credenziale statica nel repository o nel JSON.

## 10. Servizio, IPC e privilegi

### 10.1 Modello dei privilegi

| Azione | Utente standard | Servizio privilegiato / IT |
|---|---|---|
| Visualizzare stato proprio dispositivo | Sì | Sì |
| Avviare sonde approvate (rate limit) | Sì | Sì |
| Esportare report sanitizzato | Sì | Sì |
| Cambiare policy o route | No | Solo servizio con policy; amministrazione IT |
| Installare servizi / MSI | No | Solo IT |
| Eseguire comandi arbitrari come servizio | No | Non esposto |

La UI usa manifest `asInvoker`, non mostra prompt UAC e può partire all'accesso dell'utente. Il servizio opera in Session 0, senza interfaccia grafica. Nel MVP diagnostico utilizzare un'identità non privilegiata ove sufficiente. Se abilitato il modulo route, verificare i privilegi minimi effettivamente richiesti dalle API: LocalSystem può essere necessario come scelta iniziale da approvare, ma ha privilegi molto ampi; limitare ACL, SID del servizio e superfici accessibili. Non elevare genericamente il dipendente a Network Configuration Operators o amministratore locale.

### 10.2 Contratto IPC

Endpoint logico `\\.\pipe\CompanyX.NetworkTrafficManager.v1` (solo locale). Protocollo JSON UTF-8 con framing a lunghezza prefissata, max 64 KiB per richiesta (proposta), timeout 5 s e paginazione per risposte grandi. Versione protocollo distinta dalla versione applicativa.

| Operazione | Caller | Dati |
|---|---|---|
| `GetStatus` | Utente interattivo autorizzato | Stato servizio, VPN, policy, health |
| `GetSnapshotSummary` | Utente autorizzato | Inventario ridotto e sanitizzato |
| `RunApprovedDiagnostics` | Utente autorizzato | Nessun host/IP specificabile; ID sonda della policy |
| `GetRecentEvents` | Utente autorizzato | Eventi sanitizzati e paginati |
| `ExportDiagnosticReport` | Utente autorizzato | Report generato in memoria; scrittura su disco a cura della UI |
| `ReloadPolicy` | IT autorizzato | Rilettura da percorso fisso protetto; nessun payload di policy arbitrario |

Esempio request/response:

```json
{"version":1,"requestId":"demo-001","operation":"GetStatus"}
```

```json
{
  "version":1,
  "requestId":"demo-001",
  "ok":true,
  "data":{
    "serviceState":"Monitoring",
    "vpnState":"Unknown",
    "mode":"DiagnosticsOnly",
    "policyRevision":1,
    "code":"NO_APPROVAL"
  }
}
```

### 10.3 Protezione IPC

Usare DACL esplicite e identità Windows del chiamante, verificando SID/sessione; rifiutare connessioni remote e anonime (es. con `PIPE_REJECT_REMOTE_CLIENTS` tramite API native e/o controlli equivalenti verificati). Implementare protezione dal pipe squatting, creazione iniziale esclusiva dove applicabile e autenticità del server lato UI. Il nome della pipe non è un segreto. Nessuna fiducia in campi `username`, PID o ruolo inviati dal client [R9].

Validare schema, dimensioni, operazione e frequenza; evitare deserializzazione polimorfica pericolosa. Non accettare stringhe PowerShell, argomenti di shell, percorsi file, eseguibili, URL o destinazioni di rete arbitrari. Un'operazione amministrativa richiede controllo esplicito del token e del gruppo previsto, non solo visibilità del pulsante.

### 10.4 Interfacce C# concettuali

```csharp
public interface INetworkInventory
{
    Task<NetworkSnapshot> CaptureAsync(CancellationToken ct);
}
public interface IVpnDetector
{
    VpnAssessment Assess(NetworkSnapshot snapshot);
}
public interface IPolicyProvider
{
    Task<PolicyValidationResult> LoadAsync(CancellationToken ct);
}
public interface IRoutePlanner
{
    RoutePlan Preview(NetworkSnapshot snapshot, ValidatedPolicy policy);
}
public interface IApprovedRouteExecutor
{
    Task<ApplyResult> ApplyAsync(AuthorizedRoutePlan plan, CancellationToken ct);
    Task<RollbackResult> RollbackOwnedAsync(CancellationToken ct);
}
```

Sono contratti progettuali, non codice compilabile: DTO, implementazioni, validazione e test devono essere sviluppati. `AuthorizedRoutePlan` va creato esclusivamente dal Policy Engine interno, non deserializzato da richieste UI.

## 11. Interfaccia utente

UI WPF essenziale, accessibile e senza operazioni amministrative per il dipendente. L'icona system tray resta disponibile anche a finestra chiusa; chiudere la UI non arresta il servizio.

| Schermata | Dati/azioni |
|---|---|
| Dashboard | VPN, rete X, stato del servizio, policy, esito ultima diagnostica |
| Interfacce | Nome, tipo, stato, IP/gateway sanitizzati secondo ruolo |
| Diagnostica | Esegui test approvati, differenze prima/dopo VPN, tempi, codici errore |
| Policy | Revisione, modalità, validità, capacità autorizzate, regole read-only |
| Browser | Stato policy Edge e raggiungibilità proxy, se previsto |
| Supporto | Esporta report, riferimenti help desk X, versione agente |

```text
NETWORK TRAFFIC MANAGER                      [—] [X]
---------------------------------------------------
VPN Ivanti          Sconosciuta / Connessa / Offline
Rete X              Rilevata / Non rilevata
Servizio            Monitoraggio
Policy              Diagnostica - revisione 1
---------------------------------------------------
[Dashboard] [Diagnostica] [Policy] [Supporto]
Servizio Y           Non verificato
Servizio X           Non verificato
Proxy X              Non configurato
---------------------------------------------------
[Esegui diagnostica]   [Esporta report]
Le configurazioni di rete sono gestite dall'IT.
```

Messaggi non ambigui: `VPN_STATE_UNKNOWN`, `POLICY_INVALID`, `NO_APPROVAL`, `ROUTE_CONFLICT`, `ENFORCEMENT_SUSPECTED`, `PROXY_UNAVAILABLE`, `DNS_FAILURE`, `ROLLBACK_INCOMPLETE`. Nessuna diagnosi definitiva di blocco VPN senza evidenza sufficiente. Non visualizzare «protetto» o «connesso» come certificazione assoluta di sicurezza.

## 12. DNS, IPv6 e casi limite

- **DNS:** inventariare server e NRPT effettivi; preservare DNS Ivanti. Per un nome X non risolto, verificare i resolver autorizzati, lookup nel contesto corretto, cache, suffix search e split DNS. Non disabilitare NRPT, firewall o DNS aziendali. Qualunque configurazione DNS aggiuntiva richiede revisione IT.
- **IPv6:** includere nell'inventario e nella diagnostica. Il modulo route MVP è proposto solo per IPv4; nessuno split IPv6 automatico. Non disabilitare IPv6 per eludere policy. Il pilota deve dimostrare che IPv6 non crea percorsi non autorizzati.
- **Reti sovrapposte:** rilevare conflitti con X/Y, route protette e subnet domestiche; se non risolvibili, fermarsi e segnalare.
- **Mobilità:** Ethernet/Wi-Fi, DHCP, più gateway, cambio IfIndex, reti pubbliche, captive portal, modalità aereo, sleep/resume e rete domain-unreachable.
- **Reconnessione VPN:** generazione di sessione e rete; callback raggruppate con debounce di 2 s; sospensione in condizioni ambigue. Non ripristinare eccezioni in contrasto con modifiche Ivanti.
- **AD:** verificare DNS, Kerberos, accesso ai DC e refresh GPO; nessuna eccezione globale verso tutti i DC senza approvazione. Tenere conto di accesso AD non disponibile durante full tunnel.
- **Applicazioni:** account multipli, sessioni RDP, processi figli, WebView2, autenticazione integrata, download/upload, WebSocket, QUIC, WebRTC e certificati. Le policy del servizio valgono per la macchina, non eliminano la necessità di proteggere le sessioni utente.

## 13. Sicurezza e privacy

### 13.1 Threat model

| Minaccia | Contromisura |
|---|---|
| Utente standard ottiene privilegi tramite il servizio | API allowlisted, ACL/token, nessun comando o path arbitrario, fuzzing IPC |
| Manomissione binari/policy/journal | ACL protette, firme, integrità, installer per-machine, controllo reparse point |
| Modifica di policy VPN o percorso Y | Vincoli espliciti, nessuna default route, stop/rollback, test negativi |
| Proxy abusato come relay o accesso reti sensibili | ACL, auth, egress filtering, deny-by-default, verifica destinazioni |
| Esfiltrazione Y verso X/Internet | Segregazione, DLP/EDR esistenti invariati, accordi e controlli X/Y |
| DNS rebinding, nomi o indirizzi falsificati | DNS approvato, validazione indirizzi effettivi e policy, TLS verificato |
| Rete non attendibile identificata erroneamente come X | Profilo dominio autenticato + segnali amministrativi; nessuna attivazione su rete sconosciuta |
| Crash durante modifica | Journal protetto, rollback conservativo e gestione delle ownership ambigue |
| Aggiornamento compromesso | Firma codice, repository protetti, SBOM, verifica e distribuzione IT |
| Report con dati sensibili | Redazione, ACL, retention, autorizzazioni e tracciamento export |

### 13.2 Misure obbligatorie

- Non alterare filtri EDR/firewall, IP forwarding, bridge, ICS, NAT o profilo Ivanti. Nessun listener TCP accessibile dalla LAN nel servizio endpoint.
- Usare TLS con verifica certificati nelle sonde HTTPS; niente callback di validazione permissive.
- Non registrare contenuto delle richieste, token, cookie, password o query string. Indirizzi, domini e identità sono comunque potenzialmente sensibili; mascherarli/escluderli dai report utente se non necessari.
- Definire finalità, base giuridica, retention, accessi e informativa con IT/DPO nel rispetto del GDPR e delle regole aziendali applicabili. Non usare il software per monitoraggio indiscriminato dei dipendenti.
- Eseguire revisione del codice, scansione dipendenze, test di privilege escalation, firma MSI/binari e test di compatibilità EDR. Il software non deve richiedere esclusioni EDR indiscriminate.

## 14. Distribuzione Active Directory

### 14.1 Percorsi proposti

```text
%ProgramFiles%\CompanyX\NetworkTrafficManager\
    NetworkTrafficManager.Service.exe
    NetworkTrafficManager.UI.exe
    ...
%ProgramData%\CompanyX\NetworkTrafficManager\
    policy.json
    state\journal.jsonl
    logs\
HKLM\SOFTWARE\Policies\CompanyX\NetworkTrafficManager
```

Program Files e ProgramData critici scrivibili solo da amministratori e identità del servizio secondo ruolo; separare policy (sola lettura per servizio) da journal/log (scrittura servizio). Gli utenti non devono poter sostituire DLL, eseguibili, percorsi di aggiornamento o configurazione. Eventuali impostazioni UI utente in `%LocalAppData%` senza influenza sulla policy.

### 14.2 GPO e MSI

- Creare gruppo computer pilota, es. `GG-NTM-Pilot-Computers`, e OU/filtri di sicurezza con permessi `Read`/`Apply Group Policy` adeguati.
- Pacchetto MSI per-machine firmato, disponibile tramite UNC su share in sola lettura per computer target. Registrare servizio e provider Event Log nell'installer, non dalla UI. Account servizio e ACL configurati da IT.
- Assegnare MSI tramite `Computer Configuration > Policies > Software Settings > Software installation`, o strumento endpoint aziendale già in uso [R10].
- GPO dedicata per policy agente; GPO separata per Edge/proxy con targeting e rollback indipendenti. Aggiornare ADMX Edge nel Central Store se necessario.
- UI avviata al logon mediante meccanismo amministrato a privilegi standard. Nessun `AlwaysInstallElevated`.
- Verificare con `gpresult`, stato servizio, firma binari ed `edge://policy`. Pianificare restart/startup se richiesto e accesso alla share/DC prima della connessione VPN.

### 14.3 Aggiornamento e rollback

1. Passare l'agente a diagnostica / kill switch e revocare le proprie eccezioni, verificando il journal.
2. Se il pilota proxy va disattivato, rimuovere o sostituire esplicitamente la GPO proxy con quella precedente; verificare che nessuna configurazione residua imponga il proxy. Gestire valori tattooed se si usano GPP.
3. Aggiornare/disinstallare MSI tramite canale amministrativo; non rimuovere route preesistenti o Ivanti. Verifica di salute Y prima e dopo.
4. Se il DC non è raggiungibile, la scadenza della policy dell'agente limita le modifiche endpoint; per il proxy definire revoca lato server/ACL e procedura di ripristino amministrativa. La sola kill switch dell'agente non revoca le policy Edge già applicate.
5. Conservare report e journal essenziali secondo retention. Se il rollback è incompleto, aprire incidente e interrompere rollout.

## 15. Logging e requisiti non funzionali

### 15.1 Audit e monitoraggio

| Event ID proposto | Evento |
|---|---|
| 1000 | Avvio/arresto servizio |
| 1100 | Cambio rete o stato VPN |
| 1200 | Policy accettata |
| 1201 | Policy negata/scaduta |
| 1300 | Piano eccezioni generato |
| 1301 | Eccezione autorizzata applicata |
| 1302 | Conflitto/rimozione esterna, modifiche sospese |
| 1400 | Rollback completato |
| 1401 | Rollback incompleto |
| 1500 | Sonda fallita o servizio non raggiungibile |
| 1600 | Accesso IPC negato |

Ogni evento include UTC, versione agente, ID policy/revisione, correlation ID, severity, codice e contesto minimo. Possibile Windows Event Forwarding/SIEM X; nessuna telemetria verso cloud non approvati. Limitare log ripetitivi e quota. I report di supporto contengono snapshot, diff, esiti sonde, versione policy e incidenti sanitizzati; non includono segreti.

### 15.2 Obiettivi misurabili proposti

Non sono risultati di benchmark: devono essere validati su hardware pilota.

| ID | Requisito / soglia proposta |
|---|---|
| NFR-01 | CPU media agente <1% su 15 min in idle; picchi misurati separatamente |
| NFR-02 | Working set servizio <150 MiB; UI <200 MiB, in idle |
| NFR-03 | Dashboard pronta entro 3 s su PC pilota |
| NFR-04 | Rilevazione cambi rete entro 5 s nel 95% dei test controllati |
| NFR-05 | Sonde ogni 60 s, timeout 5 s; massimo concorrenza e frequenza configurabili |
| NFR-06 | Nessun UAC per uso ordinario con installazione preesistente |
| NFR-07 | Nessun aumento di privilegi dell'utente e nessun endpoint IPC remoto |
| NFR-08 | Nessuna modifica di default route, metriche o filtri Ivanti introdotta dall'agente |
| NFR-09 | Retention locale 30 giorni, limite 50 MiB per log file dell'agente, configurabile |
| NFR-10 | Modalità read-only funzionante offline, senza dipendenze cloud |
| NFR-11 | UI in italiano; stringhe localizzabili e accessibilità tastiera / high contrast |

Implementare worker con cancellation token, code limitate, timeout e debounce, senza busy polling; subscription native con deregistrazione. Definire backoff per sola diagnostica. La recovery del servizio non deve innescare nuove modifiche in caso di conflitto non risolto.

## 16. Struttura del repository

```text
NetworkTrafficManager/
├── README.md
├── docs/
│   ├── SPECIFICATION.md
│   ├── THREAT-MODEL.md
│   ├── DEPLOYMENT.md
│   ├── OPERATIONS-RUNBOOK.md
│   └── adr/
├── src/
│   ├── Ntm.Core/               # DTO, policy, planning puro
│   ├── Ntm.Windows/            # IP Helper, inventory, notifiche
│   ├── Ntm.Service/            # Worker, IPC, audit
│   ├── Ntm.Ui/                 # WPF/MVVM e tray
│   └── Ntm.Contracts/          # Protocollo IPC versionato
├── tests/
│   ├── Ntm.Core.Tests/
│   ├── Ntm.Windows.IntegrationTests/
│   ├── Ntm.Ipc.SecurityTests/
│   └── Ntm.Deployment.Tests/
├── installer/                 # WiX, ACL, firma, upgrade
├── policies/                  # JSON Schema, ADMX/ADML, esempi inerti
├── scripts/                   # Raccolta diagnostica read-only
├── Directory.Build.props
├── Directory.Packages.props
├── global.json
└── NetworkTrafficManager.sln
```

`Ntm.Core` non dipende da WPF, servizio o Windows API. `Ntm.Windows` implementa adapter testabili. La UI dipende solo dai contratti IPC. La pipeline esegue build, unit test, analisi statica, scansione vulnerabilità, generazione SBOM, pubblicazione di pacchetti firmati. Integration test che alterano rete devono essere limitati a VM/lab esplicitamente autorizzati e isolati.

## 17. Collaudo e criteri di accettazione

### 17.1 Matrice di test

| ID | Scenario | Risultato richiesto |
|---|---|---|
| T01 | VPN disconnessa, rete X | Stato noto; diagnostica corretta, nessuna modifica superflua |
| T02 | Connessione VPN full tunnel | Stato e diff registrati; servizi Y invariati |
| T03 | Policy assente/non valida/scaduta | Nessuna nuova modifica attiva |
| T04 | Eccezione X approvata e supportata | Servizio X raggiungibile; nessun effetto imprevisto su Y |
| T05 | Ivanti rimuove/nega una route | Stato Blocked; zero tentativi automatici di riaggiungerla nella sessione |
| T06 | Route equivalente preesistente | L'agente non ne acquisisce ownership e non la elimina |
| T07 | Sovrapposizione CIDR X/Y | Piano rifiutato e audit presente |
| T08 | Cambio Ethernet/Wi-Fi o DHCP | Inventario aggiornato, eccezioni non valide revocate |
| T09 | Standby/reboot/VPN reconnect | Ripristino conservativo, nessuna route orfana ove determinabile |
| T10 | Crash durante applicazione | Journal recuperabile; rollback o escalation su ambiguità |
| T11 | Upstream proxy indisponibile | Browser X segnala indisponibilità; nessun fallback non autorizzato |
| T12 | Sito X con API/CDN/IdP leciti | Flussi consentiti funzionanti, destinazioni non approvate negate |
| T13 | Browser Y e posta | Accessi e autenticazione equivalenti al baseline |
| T14 | Utente standard / IPC manipolato | Nessun comando privilegiato, token verificato e input rifiutato |
| T15 | Accesso remoto alla pipe | Negato |
| T16 | Tentativo proxy verso rete non autorizzata | Negato e registrato secondo policy |
| T17 | IPv6, QUIC, DNS, WebRTC | Nessun percorso non autorizzato; comportamento documentato |
| T18 | GPO applicata al gruppo pilota | Solo dispositivi/utenti previsti ricevono configuration/installer |
| T19 | Kill switch / revoca proxy | Eccezioni proprie rimosse ove verificabili; proxy revocato separatamente |
| T20 | MSI upgrade/uninstall | Nessuna alterazione Ivanti; stato precedente verificato |
| T21 | Sonda con credenziali utente vs servizio | Contesto chiaramente riportato; non confondere i due risultati |
| T22 | File policy/journal manomesso o ambiguo | Rifiuto e degrado sicuro, nessuna cancellazione al buio |
| T23 | Più utenti / cambio sessione | Nessuna esposizione di report altrui o escalation |
| T24 | Test prestazioni e stabilità 5 giorni | Soglie NFR rispettate o scostamenti formalmente accettati |

### 17.2 Criteri di rilascio

- G0 superato per ogni funzionalità di rete attiva; approvazioni e versione profilo VPN registrate.
- Tutti i test critici di sicurezza, rollback e servizi Y superati; nessun difetto critico aperto.
- Ogni servizio X/Y in scope verificato prima/dopo su PC pilota, con responsabile applicativo e risultato atteso.
- Nessun tentativo di aggiramento di enforcement VPN, nessuna nuova default route, nessuna modifica non autorizzata a DNS/firewall.
- Nessun UAC richiesto all'utente per operatività ordinaria.
- Runbook, procedura revoca GPO/proxy, supporto help desk, pacchetto firmato e documentazione consegnati.

## 18. Roadmap e deliverable

| Fase | Contenuto | Exit gate |
|---|---|---|
| P0 — Discovery | Analisi script, inventario X/Y, versioni Windows/Ivanti, autorizzazioni e baseline | Causa e scope sufficientemente documentati |
| P1 — Diagnostics | CLI read-only, snapshot/diff, sonde, policy schema | Test diagnostici superati |
| P2 — Agent | Servizio, UI, IPC, audit, MSI/GPO pilota in sola lettura | Test sicurezza e installazione standard |
| P3 — Approved routes (opz.) | Planner, executor, ownership, journal, rollback | G0 e test T04–T10 |
| P4 — Browser proxy (opz.) | Proxy dedicato, ACL, GPO Edge, compatibilità siti | G0 e test T11–T17 |
| P5 — Enterprise rollout | Hardening, SIEM, supporto, rollout a gruppi, revoca | Accettazione IT X/Y e change management |
| P6 — Per-app (futuro) | Studio split nativo Ivanti; valutazione WFP solo se supportata | ADR e nuova revisione sicurezza |

Deliverable: repository sorgente, build e MSI firmati, JSON Schema, file ADMX/ADML applicativo, script diagnostico, report pilota, test suite, modello delle minacce, runbook, guida GPO, piano di revoca, SBOM e registro ADR. La durata non è stimata in assenza di versione Ivanti, script e risorse disponibili.

Rollout suggerito: laboratorio isolato → 2–5 PC pilota rappresentativi → gruppo limitato dopo accettazione → estensione graduale. Queste quantità sono proposte e non rappresentano il numero reale dei dipendenti. Fermare l'espansione se emerge un degrado dei servizi Y o un incidente di sicurezza.

## 19. Questioni aperte e decisioni

### 19.1 Dati necessari prima dello sviluppo attivo

- [ ] Script attuale, con eventuali IP/host sensibili anonimizzati, e spiegazione del contesto in cui viene eseguito.
- [ ] Build Windows, architettura, versione Ivanti Client e gateway (se disponibile).
- [ ] Policy effettive Ivanti: full tunnel, route precedence, local LAN, Route Monitor, Traffic Enforcement, Always-on/lockdown e split per-app supportato.
- [ ] Snapshot pre/post VPN, evidenza dell'errore sui servizi X e del comportamento dello script.
- [ ] CIDR X/Y in scope, gateway, DNS/NRPT, subnet sovrapposte, endpoint e porte dei servizi da proteggere.
- [ ] Browser/applicazioni interessate; dipendenze HTTP(S), autenticazione SSO, API, WebView e traffico non web.
- [ ] Conferma formale di X/Y sulle eccezioni locali e sull'eventuale navigazione/proxy X.
- [ ] Asset pilota, amministratore AD/OU, EDR, standard di firma e distribuzione, owner proxy e incident handling.
- [ ] Numero di utenti, capacità proxy/egress, SLA e criteri applicativi di accettazione.

### 19.2 Registro decisioni iniziale

| ADR | Decisione proposta | Stato |
|---|---|---|
| ADR-001 | .NET 10 LTS, C#, WPF, Windows 11 x64 | Da approvare |
| ADR-002 | Separare UI standard e servizio; IPC locale ristretto | Proposta |
| ADR-003 | DiagnosticsOnly/kill switch come default | Proposta |
| ADR-004 | Rotte opzionali solo con approvazione, nessuna persistenza, rollback conservativo | Condizionata a G0 |
| ADR-005 | Proxy esplicito browser X dedicato anziché intercettazione generalizzata | Condizionata a G0 |
| ADR-006 | Nessun driver WFP nel MVP | Proposta |
| ADR-007 | Distribuzione MSI/GPO per computer pilota | Da verificare con IT X |
| ADR-008 | IPv4 per modulo route iniziale, IPv6 monitorato | Da approvare |

**Limiti del documento:** specifica preliminare, non implementazione. Non sono stati forniti script, log, configurazione Ivanti, mappa IP o accesso a PC di prova. Non è quindi dimostrata la fattibilità delle eccezioni, né verificato che i blocchi siano solamente sul firewall remoto. Le tecnologie, nomenclature, soglie, browser e fasi sono decisioni progettuali proposte, non requisiti già confermati. Nessun codice è stato compilato, testato o installato. La prima attività operativa è la discovery in sola lettura e la verifica con i responsabili di sicurezza.

## 20. Riferimenti tecnici

Documentazione ufficiale consultata il 19 novembre 2026. Verificare le pagine corrispondenti alle versioni effettivamente installate; in particolare, la documentazione Ivanti può riferirsi a release/gateway differenti.

- **R1 — Ivanti:** [Split Tunneling Overview](https://help.ivanti.com/ps/help/en_US/ISAC/vNow/cg_ics_client/split-tunneling-overview.htm).
- **R2 — Ivanti:** [Defining VPN Tunneling Role Settings](https://docs.ivanti.com/ps/help/en_us/ics/com/vtcg/defining-vpn-tunneling-role-settings).
- **R3 — Ivanti:** [Split Tunnelling — security best practices](https://help.ivanti.com/ps/help/en_US/ICS/vNow/bp/split_tunnelling.htm).
- **R4 — Microsoft Edge:** [ProxySettings policy](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/proxysettings).
- **R5 — Microsoft Edge:** [Browser policy reference](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies), [QuicAllowed](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/quicallowed), [DnsOverHttpsMode](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/dnsoverhttpsmode).
- **R6 — Microsoft:** [IP Helper functions](https://learn.microsoft.com/it-it/windows/win32/iphlp/ip-helper-functions), [CreateIpForwardEntry2](https://learn.microsoft.com/it-it/windows/win32/api/netioapi/nf-netioapi-createipforwardentry2).
- **R7 — Microsoft:** [Get-NetRoute](https://learn.microsoft.com/powershell/module/nettcpip/get-netroute?view=windowsserver2025-ps), [Find-NetRoute](https://learn.microsoft.com/en-us/powershell/module/nettcpip/find-netroute?view=windowsserver2025-ps).
- **R8 — Microsoft:** [New-NetRoute](https://learn.microsoft.com/en-us/powershell/module/nettcpip/new-netroute?view=windowsserver2025-ps).
- **R9 — Microsoft:** [Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights), [Named Pipes](https://learn.microsoft.com/windows/win32/ipc/named-pipes).
- **R10 — Microsoft:** [Use Group Policy to remotely install software](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/use-group-policy-to-install-software).
- **R11 — Squid:** [http_access](https://www.squid-cache.org/Doc/config/http_access/), [acl](https://www.squid-cache.org/Doc/config/acl/).
- **R12 — Squid:** [Access controls](https://wiki.squid-cache.org/SquidFaq/SquidAcl).
- **R13 — Squid:** [Common security pitfalls](https://wiki.squid-cache.org/SquidFaq/SecurityPitfalls).
- **R14 — Microsoft WFP:** [About Windows Filtering Platform](https://learn.microsoft.com/en-us/windows/win32/fwp/about-windows-filtering-platform), [ALE Layers](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers), [Using Bind or Connect Redirection](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection).
- **R15 — Ivanti:** [ISAC Desktop Access Methods](https://docs.ivanti.com/desktop-spg/access-methods).
- **R16 — Microsoft:** [.NET on Windows](https://learn.microsoft.com/en-us/dotnet/core/install/windows).

---

**Fine specifica — v0.1.0**
