# ClickFix and the Amatera stealer

On December 24, 2026, our scanner caught 179 hacked websites showing visitors
a fake "prove you're human" check. The check tells people to paste a command
into Windows. We followed one of those commands through five stages to a
password stealer that is very likely Amatera, the renamed ACR Stealer.

Read the report: [Prove you're human](prove-youre-human.pdf) (PDF, 24 pages).
Addresses and file hashes to block or search for are in Appendix A.

## Detection rules

If you load only one rule, load
[`ps_starts_edgeupdate.yml`](sigma/ps_starts_edgeupdate.yml). It looks for
PowerShell starting `MicrosoftEdgeUpdate.exe`, which is where the stealer hides.

The [`sigma`](sigma) folder has seven rules for process and proxy logs. They
pass a syntax check but haven't run on real logs, so start them in watch mode.
`impossible_chrome_134_2.yml` needs TLS inspection.

[`amatera-clickfix.yar`](amatera-clickfix.yar) has five YARA rules. Each one
matched its stage of the malware, with no false alarms on 114,385 Windows and
Program Files files from one PC.

    yara -r amatera-clickfix.yar <folder>

## Since the report

December 25, 2026: jsDelivr replied to our report and said it has blocked the
`habitredso98` GitHub account from section 9. Hacked websites were loading fake
checks from that account through jsDelivr. The account isn't tied to the
stealer.

## If you pasted a command

Disconnect the PC. From a different device, sign out of every account, then
change your passwords, starting with email. Section 12 has the rest.

## License

The rules are under the [MIT license](LICENSE). You can share the PDF
unchanged, with credit to Thrash'd.
