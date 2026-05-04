/* ============================================================
   engine.js — Attachment Risk Detection Engine v2
   Rule-based pattern-matching with rich educational explanations.
   ============================================================ */

const RiskEngine = (() => {

  // ── Extension Lists ──────────────────────────────────────────

  const EXECUTABLE_EXTENSIONS = new Set([
    'exe','bat','cmd','com','scr','pif','msi','msp','mst',
    'cpl','hta','inf','ins','isp','jse','lnk','reg','rgs',
    'sct','shb','shs','vbe','vbs','wsc','wsf','wsh','ws',
    'ps1','ps2','psc1','psc2','psm1','psm2',
    'jar','js','mjs','cjs',
    'py','pyw','rb','pl','sh','bash','ksh','csh',
    'app','action','command','workflow',
    'gadget','appref-ms','dll','ocx','sys','drv',
  ]);

  const EXT_DESCRIPTIONS = {
    'exe': 'Windows Executable — runs programs directly on your computer',
    'bat': 'Batch Script — executes a series of Windows commands automatically',
    'cmd': 'Command Script — similar to .bat, runs Windows command sequences',
    'com': 'DOS Executable — legacy program format, still runs on Windows',
    'scr': 'Screensaver File — actually an executable disguised as a screensaver',
    'pif': 'Program Information File — can execute commands despite its innocent name',
    'msi': 'Windows Installer — installs software and modifies your system',
    'hta': 'HTML Application — runs with full system access unlike normal web pages',
    'vbs': 'VBScript — a scripting language that can control your entire system',
    'vbe': 'Encoded VBScript — obfuscated script, hides its true intentions',
    'js':  'JavaScript File — when run outside a browser, has full system access',
    'jse': 'Encoded JavaScript — obfuscated script with hidden malicious code',
    'wsf': 'Windows Script File — can combine multiple scripting languages',
    'wsh': 'Windows Script Host — configures how scripts run on your system',
    'ps1': 'PowerShell Script — powerful automation that can modify anything on your PC',
    'lnk': 'Shortcut File — can point to and silently execute malicious programs',
    'jar': 'Java Archive — runs Java code that can access your files and network',
    'dll': 'Dynamic Link Library — code module that other programs load and execute',
    'reg': 'Registry File — modifies Windows Registry, can change system behavior',
    'inf': 'Setup Information — can trigger software installation automatically',
  };

  const ARCHIVE_EXTENSIONS = new Set([
    'zip','rar','7z','tar','gz','bz2','xz','cab','iso','img','dmg',
    'arj','lzh','ace','z','tgz',
  ]);

  const MACRO_EXTENSIONS = new Set([
    'docm','xlsm','pptm','dotm','xltm','potm','sldm','xlam','ppam','docb',
  ]);

  const SAFE_DOC_EXTENSIONS = new Set([
    'doc','docx','pdf','txt','rtf','odt','xls','xlsx','ods',
    'ppt','pptx','odp','csv','tsv','tex','md','epub',
  ]);

  const SAFE_IMAGE_EXTENSIONS = new Set([
    'jpg','jpeg','png','gif','bmp','svg','webp','ico','tif','tiff',
    'heic','heif','avif','raw','cr2','nef',
  ]);

  const SAFE_MEDIA_EXTENSIONS = new Set([
    'mp3','wav','flac','aac','ogg','wma','m4a',
    'mp4','avi','mkv','mov','wmv','flv','webm','m4v','3gp',
  ]);

  const SAFE_OTHER_EXTENSIONS = new Set([
    'html','htm','css','json','xml','yaml','yml','ini','cfg','conf',
    'log','sql','db','sqlite','bak',
    'ttf','otf','woff','woff2','eot',
  ]);

  // ── Unicode & Encoding ───────────────────────────────────────

  const RTLO_CHAR        = '\u202E';
  const RTLI_CHAR        = '\u2067';
  const ZERO_WIDTH_CHARS = ['\u200B','\u200C','\u200D','\uFEFF','\u00AD'];
  const HOMOGLYPH_MAP = {
    'а':'a','е':'e','о':'o','р':'p','с':'c','у':'y','х':'x',
    'А':'A','Е':'E','О':'O','Р':'P','С':'C','У':'Y','Х':'X',
    'і':'i','ј':'j','ѕ':'s','ԁ':'d','ɡ':'g',
  };

  const URGENCY_KEYWORDS = [
    'urgent','important','invoice','payment','receipt','confirm',
    'verify','account','security','alert','warning','action',
    'required','update','password','bank','tax','refund',
    'overdue','immediate','final','notice','claim','prize',
    'winner','lottery','free','bonus','reward',
  ];

  // ── Helpers ──────────────────────────────────────────────────

  function getExtDescription(ext) {
    return EXT_DESCRIPTIONS[ext] || `Executable format that can run code on your system`;
  }

  function parseFileName(name) {
    const trimmed = name.trim();
    const parts = trimmed.split('.');
    const baseName = parts.length > 1 ? parts.slice(0, -1).join('.') : parts[0];
    const finalExtension = parts.length > 1 ? parts[parts.length - 1].toLowerCase() : '';
    const allExtensions = parts.length > 2
      ? parts.slice(1).map(e => e.toLowerCase())
      : (finalExtension ? [finalExtension] : []);

    return { original: trimmed, baseName, finalExtension, allExtensions, parts, length: trimmed.length };
  }

  // ── Main Analysis ────────────────────────────────────────────

  function analyzeFileName(rawName) {
    if (!rawName || rawName.trim().length === 0) {
      return {
        fileName: '', verdict: 'error', riskScore: 0,
        findings: [{ severity: 'info', title: 'Empty Input', description: 'No file name was provided to analyze.', recommendation: 'Enter a filename or drag and drop a file.' }],
        breakdown: {},
      };
    }

    const parsed = parseFileName(rawName);
    const findings = [];
    let riskScore = 0;

    // ── 1. RTLO / RTLI ────────────────────────────────────────

    if (parsed.original.includes(RTLO_CHAR) || parsed.original.includes(RTLI_CHAR)) {
      riskScore += 50;
      findings.push({
        severity: 'danger',
        title: 'Right-to-Left Override (RTLO) Attack Detected',
        description: 'This file name contains a hidden Unicode character (U+202E) that <strong>reverses the reading direction</strong> of text on screen. Attackers use this to make a file like <code>photo[RTLO]exe.jpg</code> appear as <code>photogpj.exe</code> — so you think you\'re opening an image, but you\'re actually launching a program. This is one of the most deceptive file name attacks because it\'s completely invisible to the naked eye.',
        consequence: 'If opened, this file would execute as a program while appearing to be a harmless document or image. It could install malware, steal your data, or give an attacker remote access to your computer.',
        recommendation: 'Do NOT open this file. Delete it immediately and report it to your IT security team. This is almost certainly a targeted attack.',
      });
    }

    // ── 2. Zero-Width Characters ──────────────────────────────

    const foundZeroWidth = ZERO_WIDTH_CHARS.filter(c => parsed.original.includes(c));
    if (foundZeroWidth.length > 0) {
      riskScore += 25;
      findings.push({
        severity: 'danger',
        title: 'Hidden Invisible Characters Found',
        description: `This file name contains <strong>${foundZeroWidth.length} type(s) of invisible characters</strong> (zero-width spaces, soft hyphens, etc.). These characters are invisible on screen but alter the file name internally. Attackers embed them to create file names that look identical to legitimate ones but are actually different files — bypassing security filters and confusing users.`,
        consequence: 'You might confuse this file with a legitimate one because the names look identical visually. The real file could be a malicious executable hiding behind a familiar-looking name.',
        recommendation: 'Do not trust the displayed name. Verify the file through a separate trusted channel before opening.',
      });
    }

    // ── 3. Homoglyphs ────────────────────────────────────────

    const homoglyphs = [];
    for (const ch of parsed.original) {
      if (HOMOGLYPH_MAP[ch]) homoglyphs.push({ char: ch, looksLike: HOMOGLYPH_MAP[ch] });
    }
    if (homoglyphs.length > 0) {
      riskScore += 30;
      const examples = homoglyphs.slice(0, 3).map(h => `"${h.char}" looks like "${h.looksLike}"`).join(', ');
      findings.push({
        severity: 'danger',
        title: 'Fake Look-Alike Characters (Homoglyph Attack)',
        description: `This file name uses <strong>${homoglyphs.length} character(s) from non-Latin scripts</strong> (such as Cyrillic) that are visually identical to English letters. Examples found: ${examples}. For instance, the Cyrillic "а" and Latin "a" look the same but are different characters. Attackers use this to create file names that appear legitimate (like "invoice.pdf") but are actually entirely different strings that bypass security checks.`,
        consequence: 'Security software may not flag this file because its name technically doesn\'t match known malicious patterns. You might think it\'s from a trusted source when it\'s not.',
        recommendation: 'Treat this file as highly suspicious. Contact the sender through a different channel to verify the file is legitimate.',
      });
    }

    // ── 4. Double Extensions ─────────────────────────────────

    if (parsed.allExtensions.length >= 2) {
      const innerExts = parsed.allExtensions.slice(0, -1);
      const outerExt = parsed.finalExtension;
      const safeInner = innerExts.some(e => SAFE_DOC_EXTENSIONS.has(e) || SAFE_IMAGE_EXTENSIONS.has(e) || SAFE_MEDIA_EXTENSIONS.has(e));
      const execOuter = EXECUTABLE_EXTENSIONS.has(outerExt);

      if (safeInner && execOuter) {
        const fakeExt = innerExts.find(e => SAFE_DOC_EXTENSIONS.has(e) || SAFE_IMAGE_EXTENSIONS.has(e) || SAFE_MEDIA_EXTENSIONS.has(e));
        riskScore += 50;
        findings.push({
          severity: 'danger',
          title: 'Double Extension Attack — Disguised Executable',
          description: `This file uses a <strong>double extension trick</strong>: it shows <strong>.${fakeExt}</strong> to make you think it's a safe ${SAFE_DOC_EXTENSIONS.has(fakeExt) ? 'document' : SAFE_IMAGE_EXTENSIONS.has(fakeExt) ? 'image' : 'media file'}, but its <em>real</em> extension is <strong>.${outerExt}</strong> (${getExtDescription(outerExt)}). Windows determines file type by the <em>last</em> extension, so this file will <strong>execute as a program</strong>, not open as a ${fakeExt}. This is one of the most common email attachment attacks — it tricks millions of people every year.`,
          consequence: 'Double-clicking this file will NOT open a document viewer or image viewer. Instead, it will run an executable program that could install ransomware (locking all your files and demanding payment), a keylogger (recording everything you type including passwords), or a backdoor (giving hackers permanent access to your computer).',
          recommendation: 'DELETE this file immediately. Do not open it under any circumstances. If you received it by email, report it as phishing. If it appeared on a USB drive or download, scan the source for compromise.',
        });
      } else if (execOuter) {
        riskScore += 40;
        findings.push({
          severity: 'danger',
          title: 'Multiple Extensions with Executable Ending',
          description: `This file has <strong>${parsed.allExtensions.length} extensions</strong> and ends with <strong>.${outerExt}</strong> (${getExtDescription(outerExt)}). The multiple extensions are designed to confuse you about the file's true type. Since the operating system uses the <em>last</em> extension, this file will run as a program.`,
          consequence: 'Opening this file will execute code on your system. The extra extensions are a deliberate attempt to disguise its true nature.',
          recommendation: 'Do not open this file. Verify with the sender what the file actually is, using a communication channel other than the one that delivered this file.',
        });
      } else if (innerExts.some(e => EXECUTABLE_EXTENSIONS.has(e))) {
        riskScore += 20;
        findings.push({
          severity: 'warning',
          title: 'Executable Extension Found in Middle of Name',
          description: `An executable extension (<strong>.${innerExts.find(e => EXECUTABLE_EXTENSIONS.has(e))}</strong>) appears within the file name rather than at the end. While this file's final extension (<strong>.${outerExt}</strong>) is not executable, this unusual structure may indicate file name manipulation or a failed disguise attempt.`,
          consequence: 'While this file may not execute directly, the unusual naming structure suggests someone may have tampered with it.',
          recommendation: 'Proceed with caution. Verify the file source before opening.',
        });
      } else {
        riskScore += 10;
        findings.push({
          severity: 'warning',
          title: 'Multiple File Extensions Detected',
          description: `This file has <strong>${parsed.allExtensions.length} extensions</strong> (${parsed.allExtensions.map(e => '<strong>.' + e + '</strong>').join(' → ')}). Legitimate files almost never have multiple extensions. While not always malicious, this pattern is commonly used by attackers to disguise file types.`,
          consequence: 'The file may not be what it appears. Multiple extensions can confuse both users and some security software.',
          recommendation: 'Verify the file with the sender before opening. Check the final extension carefully to understand what type of file it truly is.',
        });
      }
    }

    // ── 5. Standalone Executable ─────────────────────────────

    if (EXECUTABLE_EXTENSIONS.has(parsed.finalExtension) && parsed.allExtensions.length < 2) {
      riskScore += 35;
      findings.push({
        severity: 'danger',
        title: `Executable File Detected (.${parsed.finalExtension})`,
        description: `This is a <strong>.${parsed.finalExtension}</strong> file — <strong>${getExtDescription(parsed.finalExtension)}</strong>. Unlike documents or images that are simply displayed, executable files contain instructions that your computer will <em>carry out</em>. They can modify files, install software, access your network, change system settings, and communicate with remote servers — all without asking for permission.`,
        consequence: 'If this file is malicious, opening it could: install ransomware that encrypts all your files, steal saved passwords and banking credentials, turn your computer into part of a botnet, create a backdoor for remote access, or corrupt your operating system.',
        recommendation: 'Only open executable files from sources you absolutely trust (official websites, verified developers). Never open executables received via email, messaging apps, or unknown downloads. If you must check it, upload it to VirusTotal.com first.',
      });
    }

    // ── 6. Macro-Enabled Documents ───────────────────────────

    if (MACRO_EXTENSIONS.has(parsed.finalExtension)) {
      riskScore += 25;
      const baseExt = parsed.finalExtension.replace('m', 'x');
      findings.push({
        severity: 'warning',
        title: `Macro-Enabled Document (.${parsed.finalExtension})`,
        description: `This is a <strong>macro-enabled</strong> Office document. The "m" at the end distinguishes it from a regular <strong>.${baseExt}</strong> file — it means this document contains embedded code (VBA macros) that can run automatically when opened. While macros have legitimate uses (automating tasks in spreadsheets), they are the #1 delivery method for malware in email attachments. Attackers embed malicious macros that download and install malware the moment you click "Enable Content."`,
        consequence: 'If you open this and enable macros, the embedded code could silently download malware from the internet, steal your data, or spread to other files on your computer and network.',
        recommendation: 'If you weren\'t expecting a macro-enabled document, do NOT open it. If you must open it, keep macros disabled (do NOT click "Enable Content" or "Enable Editing"). Ask the sender to resend as a regular .' + baseExt + ' file instead.',
      });
    }

    // ── 7. Archives ──────────────────────────────────────────

    if (ARCHIVE_EXTENSIONS.has(parsed.finalExtension)) {
      riskScore += 10;
      findings.push({
        severity: 'warning',
        title: `Compressed Archive File (.${parsed.finalExtension})`,
        description: `This is a compressed archive that can contain <em>any type of file</em> inside, including executables and scripts. Attackers frequently use archives to bypass email security scanners — many scanners cannot inspect the contents of compressed files, especially password-protected ones. The dangerous file is hidden inside, ready to be executed after extraction.`,
        consequence: 'The archive itself is not dangerous, but what\'s inside could be. After extracting, you might find executables, scripts, or other malicious files disguised with the techniques described above.',
        recommendation: 'Before extracting, consider: were you expecting this file? After extraction, do NOT immediately open any files inside — check their extensions carefully using this tool first.',
      });
    }

    // ── 8. Excessive Whitespace ──────────────────────────────

    const spaceRuns = parsed.original.match(/\s{3,}/g);
    if (spaceRuns) {
      riskScore += 15;
      findings.push({
        severity: 'warning',
        title: 'Suspicious Whitespace Padding',
        description: `This file name contains <strong>large gaps of spaces</strong> (${spaceRuns.length} occurrence${spaceRuns.length > 1 ? 's' : ''}). Attackers insert excessive spaces to push the real file extension far to the right, beyond what the file explorer window can display. You might see "report.pdf" in your file browser, but the full name is actually something like "report.pdf&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;.exe" — the dangerous extension is just hidden off-screen.`,
        consequence: 'You could open an executable file believing it to be a harmless document, because the true extension was hidden beyond the visible area of your file manager.',
        recommendation: 'Widen your file explorer columns to reveal the full file name, or right-click → Properties to see the complete name and true file type.',
      });
    }

    if (parsed.baseName !== parsed.baseName.trimEnd()) {
      riskScore += 15;
      findings.push({
        severity: 'warning',
        title: 'Trailing Spaces Before Extension',
        description: 'There are spaces padding the area just before the file extension. This is the same technique as excessive whitespace — designed to push the real extension out of view in your file browser.',
        consequence: 'The visible portion of the filename may look safe while the actual extension (hidden off-screen) could be dangerous.',
        recommendation: 'Check the file properties to reveal the full, untruncated file name.',
      });
    }

    // ── 9. Very Long Name ────────────────────────────────────

    if (parsed.length > 150) {
      riskScore += 10;
      findings.push({
        severity: 'warning',
        title: `Abnormally Long File Name (${parsed.length} characters)`,
        description: 'This file name is unusually long. File explorers and email clients typically truncate long names, which means the true extension at the end may be cut off and replaced with "…". Attackers exploit this display limitation to hide dangerous extensions.',
        consequence: 'You might only see the beginning of the file name in your file manager, missing the actual extension entirely.',
        recommendation: 'View the file\'s full properties to check the complete name and extension before opening.',
      });
    }

    // ── 10. Social Engineering Keywords ──────────────────────

    const lowerName = parsed.baseName.toLowerCase().replace(/[^a-z]/g, ' ');
    const foundKeywords = URGENCY_KEYWORDS.filter(kw => lowerName.includes(kw));
    if (foundKeywords.length >= 2) {
      riskScore += 10;
      findings.push({
        severity: 'info',
        title: 'Social Engineering Language Detected',
        description: `This file name contains urgency-related keywords: <strong>"${foundKeywords.join('", "')}"</strong>. Phishing attacks deliberately use alarming or urgent language ("urgent invoice," "payment required," "account warning") to trigger a panic response — making you open the file quickly without thinking critically about whether it's legitimate.`,
        consequence: 'While keyword use alone doesn\'t make a file malicious, combined with other suspicious patterns it strongly suggests a phishing or social engineering attack.',
        recommendation: 'Take a breath. Ask yourself: was I expecting this file? Does the sender\'s email address look legitimate? When in doubt, contact the supposed sender directly through a known phone number or email address — not by replying to the message.',
      });
    }

    // ── 11. No Extension ─────────────────────────────────────

    if (!parsed.finalExtension) {
      riskScore += 5;
      findings.push({
        severity: 'info',
        title: 'No File Extension Found',
        description: 'This file has no extension, which makes it impossible to determine the file type from the name alone. On Linux and macOS, files without extensions can still be executable. On Windows, the system may try to guess the file type or prompt you to choose a program.',
        consequence: 'Without an extension, you cannot verify the file type by name. The file could be anything — a text file, an image, or an executable.',
        recommendation: 'Do not open files without extensions from untrusted sources. If you need to check the file, use a hex editor or the "file" command (on Linux/macOS) to identify its actual type.',
      });
    }

    // ── 12. Safe Confirmation ────────────────────────────────

    if (findings.length === 0) {
      const isSafeDoc = SAFE_DOC_EXTENSIONS.has(parsed.finalExtension);
      const isSafeImg = SAFE_IMAGE_EXTENSIONS.has(parsed.finalExtension);
      const isSafeMedia = SAFE_MEDIA_EXTENSIONS.has(parsed.finalExtension);
      const isSafeOther = SAFE_OTHER_EXTENSIONS.has(parsed.finalExtension);

      if (isSafeDoc || isSafeImg || isSafeMedia || isSafeOther) {
        let category = isSafeDoc ? 'document' : isSafeImg ? 'image' : isSafeMedia ? 'media' : 'data';
        findings.push({
          severity: 'safe',
          title: `Standard ${category.charAt(0).toUpperCase() + category.slice(1)} File`,
          description: `<strong>.${parsed.finalExtension}</strong> is a widely-used, non-executable ${category} format. The file name structure looks normal — single extension, no Unicode tricks, no excessive spaces, and no suspicious patterns detected. This type of file is opened by a viewer/reader application and does not execute code on its own.`,
          consequence: 'This file type is generally safe to open. However, remember that this tool only analyzes the file <em>name</em> — the file content could still potentially contain embedded threats (e.g., PDF exploits), so always keep your software updated.',
          recommendation: 'This file name passes all checks. You can open it, but always ensure your document viewer and operating system are up to date with the latest security patches.',
        });
      } else {
        findings.push({
          severity: 'info',
          title: 'Uncommon File Extension',
          description: `<strong>.${parsed.finalExtension}</strong> is not in our database of common safe or dangerous extensions. The file name structure itself doesn't show suspicious patterns, but the unusual extension means we cannot confirm it's safe.`,
          consequence: 'Unknown extensions could belong to specialized software or could be renamed malicious files.',
          recommendation: 'Search online for what .${parsed.finalExtension} files are before opening. Only open if you recognize the format and trust the source.',
        });
        riskScore += 5;
      }
    }

    // ── Verdict ──────────────────────────────────────────────

    riskScore = Math.min(riskScore, 100);
    let verdict = riskScore >= 35 ? 'suspicious' : riskScore >= 15 ? 'warning' : 'safe';

    return {
      fileName: parsed.original,
      verdict,
      riskScore,
      findings,
      breakdown: {
        fullName: parsed.original,
        baseName: parsed.baseName,
        finalExtension: parsed.finalExtension || '(none)',
        allExtensions: parsed.allExtensions.length > 0 ? parsed.allExtensions.map(e => '.' + e).join(', ') : '(none)',
        characterCount: parsed.length,
        extensionCount: parsed.allExtensions.length,
      },
    };
  }

  return { analyzeFileName };
})();
