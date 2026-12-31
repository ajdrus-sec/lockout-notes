# lockout-notes

The shift account is locked again. Two PCs appear in the export. Which one should the next technician check first?

Download the repo and run this from its directory with Python 3.10 or newer. No packages to install.

```console
$ python lockout.py shift.xml
2026-04-14 06:09:10 UTC  line04  dc01.lab.example #581
  PACK-02  4776 bad password: 2
```

[shift.xml](shift.xml) is a made-up Security log, newest lockout first. Try `python lockout.py shift.xml --minutes 1`. The count drops to one. The earlier failure was 65 seconds before the lockout.

### Anteckning till nästa skift

> 06:09 UTC: line04 låstes. PACK-02 står för två felaktiga lösenord med en minuts mellanrum. DESK-03 syns också i loggen, men det senaste försöket där kom efter låsningen. Kontrollera med användaren om något på PACK-02 körs varje minut. Jämför tiderna med schemalagda jobb innan du ändrar något.

### What gets counted

Each [4740](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4740) starts a line in the report. Look back ten minutes, stopping at the previous lockout for that account. Count only [4776](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4776) with status `0xC000006A` (bad password). An already locked account (`0xC0000234`) is a different failure.

The grouping key is the recorded account name, ignoring case. Use Security exports from **one domain** with clocks in sync. Overlapping copies of the same host and record number count once. A conflicting copy stops the report. Ties use record number, then computer name; the order across machines is approximate.

This only covers NTLM checks present in the export. It cannot identify a process, rule out Kerberos failures or prove why the lockout happened.

### Input and tests

Use a single Event or an Events wrapper with Windows event XML, not a binary EVTX. In an authorised lab, this PowerShell example writes a new local file from the local Security log. Keep real exports and reports out of Git.

```powershell
$filter = @{ LogName = 'Security'; Id = 4740,4776; StartTime = (Get-Date).AddHours(-1) }
$events = Get-WinEvent -FilterHashtable $filter -ErrorAction Stop
@('<Events>'; $events | ForEach-Object { $_.ToXml() }; '</Events>') |
    Out-File -FilePath .\lab.xml -Encoding utf8 -NoClobber
```

```sh
python lockout.py lab.xml --minutes 15
python -m unittest -v
```
