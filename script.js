(() => {
  "use strict";

  /* =========================================================
     Configuration & Curated Weakness Dictionaries
     ========================================================= */

  const COMMON_PASSWORDS = new Set([
    "password", "password1", "password123", "passw0rd", "p@ssword", "p@ssw0rd",
    "123456", "1234567", "12345678", "123456789", "1234567890", "654321",
    "123123", "111111", "000000", "1234", "12345", "qwerty", "qwerty123",
    "qwertyuiop", "asdfgh", "asdfghjkl", "zxcvbn", "zxcvbnm", "abc123",
    "admin", "admin123", "administrator", "root", "toor", "guest", "test",
    "letmein", "welcome", "welcome1", "iloveyou", "monkey", "dragon",
    "sunshine", "princess", "football", "baseball", "soccer", "hockey",
    "trustno1", "master", "shadow", "superman", "batman", "spiderman",
    "access", "login", "secret", "default", "changeme", "pass123",
    "1q2w3e4r", "1qaz2wsx", "zaq12wsx", "qazwsx", "solo", "starwars",
    "freedom", "whatever", "charlie", "michael", "jessica", "ashley",
    "bailey", "nicole", "daniel", "matthew", "joshua", "andrew",
    "hunter", "ranger", "buster", "ginger", "pepper", "muffin"
  ]);

  const KEYBOARD_ROWS = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "!@#$%^&*()"
  ];

  const CHAR_POOLS = {
    upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    lower: "abcdefghijklmnopqrstuvwxyz",
    digits: "0123456789",
    special: "!@#$%^&*()-_=+[]{};:,.<>?/\\|~`"
  };

  const STRENGTH_LEVELS = [
    { level: 1, name: "Very Weak", minScore: 0 },
    { level: 2, name: "Weak", minScore: 25 },
    { level: 3, name: "Medium", minScore: 45 },
    { level: 4, name: "Strong", minScore: 65 },
    { level: 5, name: "Very Strong", minScore: 85 }
  ];

  /* =========================================================
     DOM References
     ========================================================= */

  const dom = {
    passwordInput: document.getElementById("passwordInput"),
    toggleVisibilityBtn: document.getElementById("toggleVisibilityBtn"),
    eyeIcon: document.getElementById("eyeIcon"),
    eyeOffIcon: document.getElementById("eyeOffIcon"),
    copyBtn: document.getElementById("copyBtn"),
    copyIcon: document.getElementById("copyIcon"),
    checkIcon: document.getElementById("checkIcon"),
    clearBtn: document.getElementById("clearBtn"),
    resetBtn: document.getElementById("resetBtn"),
    actionFeedback: document.getElementById("actionFeedback"),

    entropyBadge: document.getElementById("entropyBadge"),
    strengthLevelText: document.getElementById("strengthLevelText"),
    strengthScoreText: document.getElementById("strengthScoreText"),
    crackTimeText: document.getElementById("crackTimeText"),
    strengthProgressBar: document.getElementById("strengthProgressBar"),
    progressFill: document.getElementById("progressFill"),
    scaleSpans: document.querySelectorAll(".level-scale span"),

    metricLength: document.getElementById("metricLength"),
    metricUpper: document.getElementById("metricUpper"),
    metricLower: document.getElementById("metricLower"),
    metricDigits: document.getElementById("metricDigits"),
    metricSpecial: document.getElementById("metricSpecial"),

    passedCountChip: document.getElementById("passedCountChip"),
    requirementsList: document.getElementById("requirementsList"),
    suggestionsList: document.getElementById("suggestionsList"),

    lengthSlider: document.getElementById("lengthSlider"),
    lengthValue: document.getElementById("lengthValue"),
    optUpper: document.getElementById("optUpper"),
    optLower: document.getElementById("optLower"),
    optDigits: document.getElementById("optDigits"),
    optSpecial: document.getElementById("optSpecial"),
    generateBtn: document.getElementById("generateBtn"),

    historyList: document.getElementById("historyList")
  };

  /* =========================================================
     Volatile In-Memory Session State (Never Persisted)
     ========================================================= */

  const sessionHistory = [];
  const MAX_HISTORY_ITEMS = 12;
  let feedbackTimer = null;
  let copyIconTimer = null;
  let historyDebounceTimer = null;

  /* =========================================================
     Pattern Detection Helpers
     ========================================================= */

  function normalizeLeetspeak(str) {
    return str
      .toLowerCase()
      .replace(/[@4]/g, "a")
      .replace(/[0]/g, "o")
      .replace(/[1!|]/g, "i")
      .replace(/[3]/g, "e")
      .replace(/[5$]/g, "s")
      .replace(/[7]/g, "t");
  }

  function isCommonWeakPassword(password) {
    if (!password) return false;
    const lower = password.toLowerCase();
    if (COMMON_PASSWORDS.has(lower)) return true;

    const leet = normalizeLeetspeak(password);
    if (COMMON_PASSWORDS.has(leet)) return true;

    // Check common root word with simple numeric/symbol suffix or prefix (e.g., admin2025!)
    const stripped = lower.replace(/^[^a-z]+|[^a-z]+$/g, "");
    if (stripped.length >= 5 && COMMON_PASSWORDS.has(stripped)) {
      return true;
    }
    return false;
  }

  function hasRepeatedPatterns(password) {
    if (!password) return false;
    // 3 or more identical consecutive characters (e.g., "aaa", "111", "!!!")
    if (/(.)\1{2,}/.test(password)) return true;

    // Repeated multi-character chunk at least 3 times or full-string repeat (e.g., "abcabc", "121212")
    if (/^(.{1,5})\1+$/.test(password)) return true;
    if (/(.{2,4})\1{2,}/.test(password)) return true;

    // Very low character diversity for medium/long inputs
    if (password.length >= 6) {
      const uniqueCount = new Set(password).size;
      if (uniqueCount / password.length < 0.4) return true;
    }
    return false;
  }

  function hasSequentialPatterns(password) {
    if (!password || password.length < 3) return false;

    const lower = password.toLowerCase();

    // Check 3+ ascending or descending ASCII sequences in letters or digits
    let ascRun = 1;
    let descRun = 1;
    for (let i = 1; i < lower.length; i++) {
      const prev = lower.charCodeAt(i - 1);
      const curr = lower.charCodeAt(i);
      const bothAlnum =
        /[a-z0-9]/.test(lower[i - 1]) && /[a-z0-9]/.test(lower[i]);

      if (bothAlnum && curr - prev === 1) {
        ascRun += 1;
        descRun = 1;
      } else if (bothAlnum && prev - curr === 1) {
        descRun += 1;
        ascRun = 1;
      } else {
        ascRun = 1;
        descRun = 1;
      }

      if (ascRun >= 3 || descRun >= 3) return true;
    }

    // Check 4+ character keyboard walk sequences (forward or reverse)
    for (const row of KEYBOARD_ROWS) {
      const revRow = row.split("").reverse().join("");
      for (let i = 0; i <= row.length - 4; i++) {
        const fwd = row.slice(i, i + 4);
        const rev = revRow.slice(i, i + 4);
        if (lower.includes(fwd) || lower.includes(rev)) {
          return true;
        }
      }
    }

    return false;
  }

  /* =========================================================
     Core Password Analysis Engine
     ========================================================= */

  function analyzePassword(password) {
    const length = password.length;
    const upperCount = (password.match(/[A-Z]/g) || []).length;
    const lowerCount = (password.match(/[a-z]/g) || []).length;
    const digitCount = (password.match(/[0-9]/g) || []).length;
    const specialCount = (password.match(/[^A-Za-z0-9]/g) || []).length;

    const hasMinLength = length >= 8;
    const hasRecommendedLength = length >= 12;
    const hasUpper = upperCount > 0;
    const hasLower = lowerCount > 0;
    const hasDigits = digitCount > 0;
    const hasSpecial = specialCount > 0;

    const isCommon = isCommonWeakPassword(password);
    const hasRepeats = hasRepeatedPatterns(password);
    const hasSequences = hasSequentialPatterns(password);

    // Character pool size R for entropy calculation
    let poolSize = 0;
    if (hasLower) poolSize += 26;
    if (hasUpper) poolSize += 26;
    if (hasDigits) poolSize += 10;
    if (hasSpecial) poolSize += 33;

    const rawEntropy = length > 0 && poolSize > 0
      ? length * Math.log2(poolSize)
      : 0;

    // Effective entropy adjusts for structural weaknesses
    let effectiveEntropy = rawEntropy;
    if (isCommon) {
      effectiveEntropy = Math.min(effectiveEntropy, 10);
    } else {
      if (hasSequences) effectiveEntropy *= 0.65;
      if (hasRepeats) effectiveEntropy *= 0.7;
    }

    // Scoring (0 - 100)
    let score = 0;
    if (length > 0) {
      // Length component (max 40)
      if (length < 8) {
        score += Math.round(length * 1.6);
      } else if (length < 12) {
        score += 18 + (length - 8) * 3; // 18..27
      } else if (length < 16) {
        score += 30 + (length - 12) * 2; // 30..36
      } else {
        score += 40;
      }

      // Character diversity component (max 40)
      if (hasUpper) score += 10;
      if (hasLower) score += 10;
      if (hasDigits) score += 10;
      if (hasSpecial) score += 10;

      // Entropy depth bonus (max 20)
      if (effectiveEntropy >= 90) score += 20;
      else if (effectiveEntropy >= 75) score += 15;
      else if (effectiveEntropy >= 60) score += 10;
      else if (effectiveEntropy >= 45) score += 5;

      // Penalties
      if (hasRepeats) score -= 15;
      if (hasSequences) score -= 18;

      // Guardrails so short or common passwords cannot rank high
      if (!hasMinLength) {
        score = Math.min(score, 36);
      } else if (length < 10) {
        score = Math.min(score, 64);
      }

      if (isCommon) {
        score = Math.min(score, 12);
      }

      score = Math.max(4, Math.min(100, score));
    }

    const levelObj = length === 0
      ? { level: 0, name: "Awaiting Input" }
      : [...STRENGTH_LEVELS].reverse().find((item) => score >= item.minScore) || STRENGTH_LEVELS[0];

    const requirements = [
      {
        id: "minLen",
        label: "At least 8 characters",
        passed: hasMinLength
      },
      {
        id: "recLen",
        label: "12+ characters recommended",
        passed: hasRecommendedLength
      },
      {
        id: "upper",
        label: "Uppercase letters (A–Z)",
        passed: hasUpper
      },
      {
        id: "lower",
        label: "Lowercase letters (a–z)",
        passed: hasLower
      },
      {
        id: "digits",
        label: "Numbers (0–9)",
        passed: hasDigits
      },
      {
        id: "special",
        label: "Special characters (@, #, $, !)",
        passed: hasSpecial
      },
      {
        id: "noCommon",
        label: "Not a common weak password",
        passed: length > 0 && !isCommon
      },
      {
        id: "noPatterns",
        label: "No repeated or sequential patterns",
        passed: length > 0 && !hasRepeats && !hasSequences
      }
    ];

    const suggestions = buildSuggestions({
      length,
      hasMinLength,
      hasRecommendedLength,
      hasUpper,
      hasLower,
      hasDigits,
      hasSpecial,
      isCommon,
      hasRepeats,
      hasSequences,
      effectiveEntropy
    });

    return {
      length,
      upperCount,
      lowerCount,
      digitCount,
      specialCount,
      entropyBits: effectiveEntropy,
      score,
      level: levelObj.level,
      levelName: levelObj.name,
      crackTime: estimateCrackTime(effectiveEntropy, length),
      requirements,
      suggestions
    };
  }

  function buildSuggestions(ctx) {
    if (ctx.length === 0) {
      return [
        {
          tone: "info",
          text: "Start typing or generate a password to run real-time vulnerability diagnostics."
        }
      ];
    }

    const items = [];

    if (ctx.isCommon) {
      items.push({
        tone: "warn",
        text: "Matches a widely known weak password. Replace it completely with an unpredictable phrase or random string."
      });
    }
    if (!ctx.hasMinLength) {
      items.push({
        tone: "warn",
        text: "Increase length to at least 8 characters (12–16+ characters strongly advised)."
      });
    } else if (!ctx.hasRecommendedLength) {
      items.push({
        tone: "info",
        text: "Extend length to 12–16+ characters to substantially boost entropy against brute-force attacks."
      });
    }
    if (!ctx.hasUpper) {
      items.push({
        tone: "info",
        text: "Add uppercase letters (A–Z) to expand the character pool."
      });
    }
    if (!ctx.hasLower) {
      items.push({
        tone: "info",
        text: "Include lowercase letters (a–z) for balanced character diversity."
      });
    }
    if (!ctx.hasDigits) {
      items.push({
        tone: "info",
        text: "Include numeric digits (0–9) in non-predictable positions."
      });
    }
    if (!ctx.hasSpecial) {
      items.push({
        tone: "info",
        text: "Include special characters (e.g., !, @, #, $, %, &) to increase pool size."
      });
    }
    if (ctx.hasRepeats) {
      items.push({
        tone: "warn",
        text: "Avoid repeated characters or repeating blocks; they sharply reduce effective entropy."
      });
    }
    if (ctx.hasSequences) {
      items.push({
        tone: "warn",
        text: "Remove sequential characters or keyboard walks (such as 123, abc, or qwer)."
      });
    }

    if (items.length === 0) {
      items.push({
        tone: "good",
        text: `Excellent resilience (${ctx.effectiveEntropy.toFixed(1)} bits). Store it in a password manager and enable 2FA.`
      });
    }

    return items;
  }

  function estimateCrackTime(entropyBits, length) {
    if (length === 0) return "—";
    if (entropyBits <= 24) return "Instant";

    // Assumes high-end offline cracking rig at 10^10 (10 billion) guesses/sec
    const guessesPerSec = 1e10;
    const avgGuesses = Math.pow(2, entropyBits - 1);
    const seconds = avgGuesses / guessesPerSec;

    if (seconds < 1) return "Instant";
    if (seconds < 60) return `${Math.round(seconds)} sec`;
    const minutes = seconds / 60;
    if (minutes < 60) return `${Math.round(minutes)} min`;
    const hours = minutes / 60;
    if (hours < 24) return `${Math.round(hours)} hrs`;
    const days = hours / 24;
    if (days < 30) return `${Math.round(days)} days`;
    const months = days / 30.44;
    if (months < 12) return `${Math.round(months)} months`;
    const years = days / 365.25;
    if (years < 1000) return `${Math.round(years)} yrs`;
    if (years < 1e6) return `${(years / 1000).toFixed(1)}K yrs`;
    if (years < 1e9) return `${(years / 1e6).toFixed(1)}M yrs`;
    return "Centuries+";
  }

  /* =========================================================
     CSPRNG Password Generator (window.crypto.getRandomValues)
     ========================================================= */

  function secureRandomInt(maxExclusive) {
    const array = new Uint32Array(1);
    const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
    let rand;
    do {
      window.crypto.getRandomValues(array);
      rand = array[0];
    } while (rand >= limit);
    return rand % maxExclusive;
  }

  function generateSecurePassword(length, options) {
    const selectedPools = [];
    if (options.upper) selectedPools.push(CHAR_POOLS.upper);
    if (options.lower) selectedPools.push(CHAR_POOLS.lower);
    if (options.digits) selectedPools.push(CHAR_POOLS.digits);
    if (options.special) selectedPools.push(CHAR_POOLS.special);

    if (selectedPools.length === 0) {
      return null;
    }

    const combinedPool = selectedPools.join("");
    const chars = [];

    // Guarantee at least one character from every selected pool
    for (const pool of selectedPools) {
      chars.push(pool[secureRandomInt(pool.length)]);
    }

    while (chars.length < length) {
      chars.push(combinedPool[secureRandomInt(combinedPool.length)]);
    }

    // Fisher-Yates shuffle using CSPRNG
    for (let i = chars.length - 1; i > 0; i--) {
      const j = secureRandomInt(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }

    return chars.join("");
  }

  /* =========================================================
     UI Rendering & Session History (Metadata Only)
     ========================================================= */

  function setFeedback(message, isError = false) {
    clearTimeout(feedbackTimer);
    dom.actionFeedback.textContent = message;
    dom.actionFeedback.classList.toggle("is-error", isError);
    if (message) {
      feedbackTimer = setTimeout(() => {
        dom.actionFeedback.textContent = "";
        dom.actionFeedback.classList.remove("is-error");
      }, 2800);
    }
  }

  function renderAnalysis(result) {
    // Entropy & score readouts
    dom.entropyBadge.textContent = `${result.entropyBits.toFixed(1)} bits entropy`;
    dom.strengthScoreText.textContent = `Score: ${result.score} / 100`;
    dom.crackTimeText.textContent = `Est. Crack Time: ${result.crackTime}`;

    // Badge & Progress Bar
    dom.strengthLevelText.textContent = result.levelName;
    dom.strengthLevelText.className = `strength-badge ${result.level === 0 ? "level-empty" : `level-${result.level}`}`;

    dom.progressFill.style.width = `${result.score}%`;
    dom.progressFill.className = `progress-fill ${result.level > 0 ? `level-${result.level}` : ""}`;
    dom.strengthProgressBar.setAttribute("aria-valuenow", String(result.score));

    dom.scaleSpans.forEach((span) => {
      const spanLevel = Number(span.getAttribute("data-level"));
      span.classList.toggle("is-current", spanLevel === result.level);
    });

    // Composition metrics
    updateMetricTile(dom.metricLength, result.length);
    updateMetricTile(dom.metricUpper, result.upperCount);
    updateMetricTile(dom.metricLower, result.lowerCount);
    updateMetricTile(dom.metricDigits, result.digitCount);
    updateMetricTile(dom.metricSpecial, result.specialCount);

    // Requirements checklist
    const passedCount = result.requirements.filter((r) => r.passed).length;
    dom.passedCountChip.textContent = `${passedCount} / ${result.requirements.length} Checks`;

    dom.requirementsList.replaceChildren();
    const isEmpty = result.length === 0;
    for (const req of result.requirements) {
      const li = document.createElement("li");
      li.className = `req-item ${isEmpty ? "is-idle" : req.passed ? "is-pass" : "is-fail"}`;

      const dot = document.createElement("span");
      dot.className = "req-dot";
      dot.setAttribute("aria-hidden", "true");
      dot.textContent = isEmpty ? "•" : req.passed ? "✓" : "✕";

      const text = document.createElement("span");
      text.textContent = req.label;

      li.append(dot, text);
      dom.requirementsList.appendChild(li);
    }

    // Suggestions
    dom.suggestionsList.replaceChildren();
    for (const sug of result.suggestions) {
      const li = document.createElement("li");
      li.className = `suggestion-item ${sug.tone === "warn" ? "is-warn" : sug.tone === "good" ? "is-good" : ""}`;
      li.textContent = sug.text;
      dom.suggestionsList.appendChild(li);
    }
  }

  function updateMetricTile(valueEl, count) {
    valueEl.textContent = String(count);
    const tile = valueEl.closest(".metric-tile");
    if (tile) {
      tile.classList.toggle("is-active", count > 0);
    }
  }

  function recordSessionHistory(result, source) {
    if (result.length === 0) return;

    const latest = sessionHistory[0];
    const entropyRounded = Number(result.entropyBits.toFixed(1));

    // Avoid duplicate consecutive metadata entries from blur/debounce
    if (
      latest &&
      latest.length === result.length &&
      latest.score === result.score &&
      latest.entropyBits === entropyRounded &&
      latest.source === source
    ) {
      return;
    }

    const now = new Date();
    const timeStr = now.toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit"
    });

    // Store ONLY non-sensitive metadata — never the password string
    sessionHistory.unshift({
      time: timeStr,
      length: result.length,
      score: result.score,
      level: result.level,
      levelName: result.levelName,
      entropyBits: entropyRounded,
      source
    });

    if (sessionHistory.length > MAX_HISTORY_ITEMS) {
      sessionHistory.pop();
    }

    renderSessionHistory();
  }

  function renderSessionHistory() {
    dom.historyList.replaceChildren();

    if (sessionHistory.length === 0) {
      const emptyLi = document.createElement("li");
      emptyLi.className = "history-empty";
      emptyLi.textContent = "No checks recorded yet in this session.";
      dom.historyList.appendChild(emptyLi);
      return;
    }

    for (const entry of sessionHistory) {
      const li = document.createElement("li");
      li.className = "history-entry";

      const left = document.createElement("div");
      left.className = "history-left";

      const title = document.createElement("span");
      title.className = "history-title";
      title.textContent = `${entry.length} chars • ${entry.source}`;

      const meta = document.createElement("span");
      meta.className = "history-meta";
      meta.textContent = `${entry.time} • ${entry.entropyBits.toFixed(1)} bits • Score ${entry.score}/100`;

      left.append(title, meta);

      const right = document.createElement("div");
      right.className = "history-right";

      const badge = document.createElement("span");
      badge.className = `strength-badge level-${entry.level}`;
      badge.textContent = entry.levelName;

      right.appendChild(badge);
      li.append(left, right);
      dom.historyList.appendChild(li);
    }
  }

  /* =========================================================
     Event Handlers
     ========================================================= */

  function handlePasswordInput() {
    const val = dom.passwordInput.value;
    const result = analyzePassword(val);
    renderAnalysis(result);

    clearTimeout(historyDebounceTimer);
    if (val.length > 0) {
      historyDebounceTimer = setTimeout(() => {
        recordSessionHistory(analyzePassword(dom.passwordInput.value), "Manual");
      }, 1000);
    }
  }

  function handleToggleVisibility() {
    const isHidden = dom.passwordInput.type === "password";
    dom.passwordInput.type = isHidden ? "text" : "password";
    dom.toggleVisibilityBtn.setAttribute("aria-pressed", String(isHidden));
    dom.toggleVisibilityBtn.setAttribute("aria-label", isHidden ? "Hide password" : "Show password");
    dom.toggleVisibilityBtn.classList.toggle("is-active", isHidden);
    dom.eyeIcon.classList.toggle("hidden", isHidden);
    dom.eyeOffIcon.classList.toggle("hidden", !isHidden);
  }

  async function handleCopy() {
    const val = dom.passwordInput.value;
    if (!val) {
      setFeedback("Enter or generate a password before copying.", true);
      return;
    }

    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(val);
      } else {
        // Local fallback when opened directly via file://
        const prevType = dom.passwordInput.type;
        dom.passwordInput.type = "text";
        dom.passwordInput.select();
        document.execCommand("copy");
        dom.passwordInput.type = prevType;
        window.getSelection()?.removeAllRanges();
      }

      dom.copyIcon.classList.add("hidden");
      dom.checkIcon.classList.remove("hidden");
      dom.copyBtn.classList.add("is-active");
      clearTimeout(copyIconTimer);
      copyIconTimer = setTimeout(() => {
        dom.copyIcon.classList.remove("hidden");
        dom.checkIcon.classList.add("hidden");
        dom.copyBtn.classList.remove("is-active");
      }, 1600);

      setFeedback("Password copied to clipboard.");
    } catch {
      setFeedback("Clipboard access was blocked by the browser.", true);
    }
  }

  function handleClear() {
    clearTimeout(historyDebounceTimer);
    dom.passwordInput.value = "";
    renderAnalysis(analyzePassword(""));
    dom.passwordInput.focus();
    setFeedback("Input cleared.");
  }

  function handleGenerate() {
    clearTimeout(historyDebounceTimer);
    const length = Number(dom.lengthSlider.value);
    const options = {
      upper: dom.optUpper.checked,
      lower: dom.optLower.checked,
      digits: dom.optDigits.checked,
      special: dom.optSpecial.checked
    };

    const generated = generateSecurePassword(length, options);
    if (!generated) {
      setFeedback("Select at least one character set to generate a password.", true);
      return;
    }

    dom.passwordInput.value = generated;
    const result = analyzePassword(generated);
    renderAnalysis(result);
    recordSessionHistory(result, "Generated");
    setFeedback(`Generated ${length}-character CSPRNG password.`);
  }

  function handleResetAll() {
    clearTimeout(historyDebounceTimer);
    dom.passwordInput.value = "";

    // Restore masked input state
    if (dom.passwordInput.type !== "password") {
      handleToggleVisibility();
    }

    // Reset generator options
    dom.lengthSlider.value = "16";
    dom.lengthValue.textContent = "16";
    dom.optUpper.checked = true;
    dom.optLower.checked = true;
    dom.optDigits.checked = true;
    dom.optSpecial.checked = true;

    // Clear volatile session history
    sessionHistory.length = 0;
    renderSessionHistory();
    renderAnalysis(analyzePassword(""));
    setFeedback("All inputs and session history reset.");
  }

  /* =========================================================
     Initialization
     ========================================================= */

  function init() {
    dom.passwordInput.addEventListener("input", handlePasswordInput);
    dom.passwordInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && dom.passwordInput.value.length > 0) {
        clearTimeout(historyDebounceTimer);
        recordSessionHistory(analyzePassword(dom.passwordInput.value), "Manual");
      }
    });

    dom.toggleVisibilityBtn.addEventListener("click", handleToggleVisibility);
    dom.copyBtn.addEventListener("click", handleCopy);
    dom.clearBtn.addEventListener("click", handleClear);
    dom.resetBtn.addEventListener("click", handleResetAll);
    dom.generateBtn.addEventListener("click", handleGenerate);

    dom.lengthSlider.addEventListener("input", () => {
      dom.lengthValue.textContent = dom.lengthSlider.value;
    });

    renderAnalysis(analyzePassword(""));
    renderSessionHistory();
  }

  init();
})();
