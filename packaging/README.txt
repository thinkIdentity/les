LES (Local Exposure Scanner)
============================

LES checks this computer the way an infostealer would (credentials, AI agent
settings, supply-chain and persistence risks, OS hardening) and writes one
HTML report. It is offline and read-only: it never uses the network, never
changes anything, and never shows or saves secret values.

Needs: macOS 13+, Windows 10 22H2 or 11, or 64-bit Linux. No admin rights,
no runtime, no internet connection.

Which file: x64 is for Intel and AMD processors (almost every Windows PC and
Linux server); arm64 is for ARM ones (Snapdragon laptops, Surface Pro X,
Raspberry Pi). The macOS files run on both Apple silicon and Intel Macs.


1. Check the download first
---------------------------
Download SHA256SUMS from the same release page, then:

  macOS     shasum -a 256 -c SHA256SUMS --ignore-missing
  Linux     sha256sum -c SHA256SUMS --ignore-missing
  Windows   Get-FileHash .\les-<version>-windows-x64.zip -Algorithm SHA256
            (compare the hash with the line in SHA256SUMS)

If the release has SHA256SUMS.sig, also check that SHA256SUMS itself is
genuine, with OpenSSH (built into macOS, Linux and Windows 10+). Take
allowed_signers from the repository at the release tag
(packaging/allowed_signers), not from the release page:

  ssh-keygen -Y verify -f allowed_signers -I les-release -n les-release -s SHA256SUMS.sig < SHA256SUMS

(On Windows, run it with cmd /c "..." so the file is passed unchanged.)

If a check fails, delete the file and do not run it.


2. Run it
---------
  macOS (.dmg)   open the disk image, then in Terminal:  /Volumes/LES*/les
  macOS (.pkg)   after installing:                       les
  Linux          tar -xzf les-<version>-linux-<arch>.tar.gz
                 ./les-<version>-linux-<arch>/les
  Windows        double-click les.exe, or in PowerShell: .\les.exe

LES first shows what it will read and what it will never do. Nothing is read
until you choose the categories and confirm. The report is saved in the
les-reports folder in your home folder, readable only by you. Opening it in
your browser opens a local file and makes no network request.

  les --help     all options
  les --version  version, commit and build date


3. Unsigned builds (until signing certificates are in place)
-------------------------------------------------------------
Packages that are not signed are for internal testing. The operating system
warns that the developer cannot be verified. Only continue after step 1.

  macOS     Run les once; macOS blocks it. Open System Settings > Privacy &
            Security, find "les was blocked" and choose Open Anyway.
  Windows   Before unzipping: right-click the .zip > Properties > Unblock.
            If SmartScreen appears: More info > Run anyway.
  Linux     No warning.

Signed releases open without these steps. Never bypass a warning on a file
whose checksum does not match.


4. Remove
---------
  .dmg, .zip, .tar.gz   delete the file or folder
  .pkg                  sudo rm /usr/local/bin/les
                        sudo pkgutil --forget com.github.thinkidentity.les

Then delete the les-reports folder once you have acted on the findings: the
reports show where your secrets are. LES installs nothing else.

Source, documentation and issues: https://github.com/thinkIdentity/les
Licence: Apache-2.0 (see LICENSE and NOTICE).
