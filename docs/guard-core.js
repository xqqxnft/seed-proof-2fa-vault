"use strict";
var XQGuard = (() => {
  var __defProp = Object.defineProperty;
  var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __hasOwnProp = Object.prototype.hasOwnProperty;
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, { get: all[name], enumerable: true });
  };
  var __copyProps = (to, from, except, desc) => {
    if (from && typeof from === "object" || typeof from === "function") {
      for (let key of __getOwnPropNames(from))
        if (!__hasOwnProp.call(to, key) && key !== except)
          __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
    }
    return to;
  };
  var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

  // src/security-guard.ts
  var security_guard_exports = {};
  __export(security_guard_exports, {
    checkSignature: () => checkSignature,
    checkSite: () => checkSite,
    levenshtein: () => levenshtein
  });
  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;
    let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      const cur = [i];
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      }
      prev = cur;
    }
    return prev[b.length];
  }
  var TRUSTED_DOMAINS = [
    "uniswap.org",
    "app.uniswap.org",
    "opensea.io",
    "aave.com",
    "app.aave.com",
    "metamask.io",
    "etherscan.io",
    "binance.com",
    "pancakeswap.finance",
    "curve.fi",
    "lido.fi",
    "bscscan.com",
    "basescan.org",
    "arbiscan.io",
    "polygonscan.com",
    "coinbase.com",
    "wallet.coinbase.com",
    "1inch.io",
    "sushi.com",
    "balancer.fi",
    "compound.finance",
    "ens.domains",
    "app.ens.domains",
    "blur.io",
    "magiceden.io",
    "safe.global",
    "app.safe.global",
    "rabby.io",
    "trustwallet.com",
    "phantom.com",
    "zama.ai",
    "relay.link",
    "jumper.exchange",
    "localhost",
    "127.0.0.1"
  ];
  var TRUSTED_BASES = [...new Set(TRUSTED_DOMAINS.map((d) => baseDomain(d)))];
  var BRANDS = ["uniswap", "opensea", "metamask", "etherscan", "binance", "pancakeswap", "coinbase", "ledger", "trustwallet", "phantom", "aave", "lido"];
  var KNOWN_PHISHING = [
    "finance.eligibility.cfd",
    "eligibility.cfd"
  ];
  var SUSPICIOUS_TLDS = /* @__PURE__ */ new Set([
    "cfd",
    "xyz",
    "top",
    "click",
    "tk",
    "ml",
    "ga",
    "gq",
    "cf",
    "icu",
    "buzz",
    "rest",
    "sbs",
    "bond",
    "cyou",
    "monster",
    "quest",
    "lol",
    "work",
    "zip",
    "mov",
    "cam",
    "autos",
    "beauty"
  ]);
  var SUSPICIOUS_KEYWORDS = [
    "claim",
    "eligibility",
    "airdrop",
    "reward",
    "verify-wallet",
    "verifywallet",
    "connect-sync",
    "wallet-connect",
    "walletconnect-",
    "sync-wallet",
    "validate-wallet",
    "rectify",
    "restore-wallet",
    "mint-live",
    "free-mint",
    "giveaway",
    "bonus",
    "drainer",
    "secure-wallet",
    "unlock-wallet"
  ];
  var CONFUSABLES = {
    "\u0430": "a",
    "\u0435": "e",
    "\u043E": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0456": "i",
    "\u0458": "j",
    "\u0455": "s",
    "\u0501": "d",
    "\u04BB": "h",
    "\u04CF": "l",
    "\u051B": "q",
    "\u051D": "w",
    "\u03BD": "v",
    "\u03BF": "o",
    "\u03B1": "a",
    "\u03C1": "p",
    "\u03C4": "t",
    "\u03B9": "i",
    "\u03BA": "k",
    "0": "o",
    "1": "l"
  };
  function baseDomain(host) {
    const parts = host.split(".").filter(Boolean);
    if (parts.length <= 2) return host;
    const last2 = parts.slice(-2).join(".");
    if (/^(co|com|org|net)\.[a-z]{2}$/.test(last2) && parts.length >= 3) return parts.slice(-3).join(".");
    return last2;
  }
  function foldConfusables(s) {
    return [...s].map((ch) => CONFUSABLES[ch] ?? ch).join("");
  }
  function isIpLiteral(host) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
    if (/^\[?[0-9a-f:]+\]?$/.test(host) && host.includes(":")) return true;
    if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) return true;
    return false;
  }
  function isTrusted(host) {
    if (TRUSTED_DOMAINS.includes(host)) return true;
    const base = baseDomain(host);
    return TRUSTED_BASES.includes(base) && (host === base || host.endsWith("." + base));
  }
  function checkSite(input) {
    const raw = typeof input === "string" ? input.trim() : "";
    const reasons = [];
    let score = 0;
    const add = (pts, reason) => {
      score += pts;
      reasons.push(reason);
    };
    const whyParts = [];
    if (!raw) {
      return { ok: true, risk: "caution", score: 50, verdict: "CAUTION \u2014 No address entered", why: "Trustworthiness could not be assessed because no site address was entered.", reasons: ["Empty address."], normalizedHost: "" };
    }
    let scheme = "";
    let host = "";
    let unicodeHost = "";
    let parseOk = true;
    const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw);
    const candidate = hasScheme ? raw : "https://" + raw.replace(/^\/\//, "");
    try {
      const u = new URL(candidate);
      scheme = u.protocol.replace(":", "").toLowerCase();
      host = u.hostname.toLowerCase().replace(/\.$/, "");
      const m = candidate.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[\/?#]/)[0].split("@").pop() ?? "";
      unicodeHost = m.replace(/:\d+$/, "").toLowerCase();
      if (u.username || u.password) add(30, "The address contains a username/password section (@), a trick used to hide the real domain.");
    } catch {
      parseOk = false;
    }
    if (!parseOk || !host) {
      return { ok: true, risk: "danger", score: 90, verdict: "UNSAFE \u2014 Address could not be read", why: "The entered address could not be read as a valid site address, so it cannot be considered trustworthy.", reasons: ["Invalid URL format."], normalizedHost: "" };
    }
    let danger = false;
    let caution = false;
    if (scheme === "http") {
      add(30, "The site uses unencrypted HTTP; the connection can be read or modified by third parties.");
      caution = true;
      whyParts.push("an unencrypted HTTP connection");
    } else if (scheme !== "https") {
      add(40, "Unexpected address scheme: " + scheme + ": (only HTTPS is secure).");
      danger = true;
      whyParts.push("a non-HTTPS address scheme");
    } else if (!hasScheme) {
      reasons.push("No scheme specified; HTTPS was assumed.");
    } else {
      reasons.push("HTTPS is used.");
    }
    if (isIpLiteral(host)) {
      add(45, "A raw IP address is used instead of a domain name; legitimate dApps are almost never served from an IP address.");
      danger = true;
      whyParts.push("use of an IP address instead of a domain name");
    }
    const labels = host.split(".");
    const puny = labels.some((l) => l.startsWith("xn--"));
    const nonAscii = /[^\x00-\x7f]/.test(unicodeHost);
    if (puny || nonAscii) {
      let decoded = unicodeHost;
      try {
        decoded = puny ? new URL("https://" + host).hostname && decodePunyHost(host) : unicodeHost;
      } catch {
      }
      add(45, "The domain contains punycode (xn--) or non-ASCII characters" + (decoded && decoded !== host ? " (displayed as: " + decoded + ")" : "") + "; this may be a lookalike-character (homograph) impersonation attack.");
      danger = true;
      whyParts.push("a punycode / lookalike-character impersonation domain");
    }
    const folded = foldConfusables(decodePunyHost(host));
    const base = baseDomain(host);
    const trusted = isTrusted(host) && !puny && !nonAscii;
    if (KNOWN_PHISHING.some((p) => host === p || host.endsWith("." + p) || base === p)) {
      add(80, "This domain is on a known phishing list.");
      danger = true;
      whyParts.unshift("its presence on a known phishing list");
    }
    if (trusted) {
      reasons.push("The domain is on the list of known trusted dApps/services.");
    } else if (!isIpLiteral(host)) {
      let best = null;
      for (const t of TRUSTED_DOMAINS) {
        if (t === "localhost" || t === "127.0.0.1") continue;
        const tb = baseDomain(t);
        for (const cand of /* @__PURE__ */ new Set([host, base, folded, baseDomain(folded)])) {
          const dist = Math.min(levenshtein(cand, t), levenshtein(cand, tb));
          if (!best || dist < best.dist) best = { d: tb, dist };
        }
      }
      if (best && best.dist > 0 && best.dist <= 2 && base.length >= 5) {
        add(best.dist === 1 ? 55 : 40, "The domain closely resembles the trusted '" + best.d + "' address (edit distance " + best.dist + "); this may be typosquatting.");
        danger = true;
        whyParts.push("a domain impersonating '" + best.d + "'");
      } else {
        const flat = folded.replace(/[^a-z0-9]/g, "");
        const brand = BRANDS.find((b) => flat.includes(b) && !baseDomain(folded).startsWith(b + "."));
        if (brand) {
          add(35, "The domain contains the '" + brand + "' brand but is not its official domain; it may be a fake site.");
          caution = true;
          whyParts.push("use of the '" + brand + "' brand on a non-official domain");
        }
      }
    }
    const tld = labels[labels.length - 1] ?? "";
    const kwHits = SUSPICIOUS_KEYWORDS.filter((k) => host.includes(k));
    if (!trusted && SUSPICIOUS_TLDS.has(tld)) {
      add(kwHits.length ? 30 : 18, "The top-level domain '." + tld + "' is frequently used by phishing sites.");
      caution = true;
      if (!kwHits.length) whyParts.push("a suspicious '." + tld + "' extension");
    }
    if (!trusted && kwHits.length) {
      add(Math.min(45, 25 + 10 * (kwHits.length - 1)), "The domain contains suspicious word(s): " + kwHits.join(", ") + ". Wallet drainer sites commonly use terms like 'claim / airdrop / eligibility / reward'.");
      if (SUSPICIOUS_TLDS.has(tld) || kwHits.length >= 2 || scheme === "http") danger = true;
      else caution = true;
      whyParts.push("a suspicious claim/airdrop pattern");
    }
    if (!trusted && !isIpLiteral(host) && labels.length >= 4) {
      add(10, "The domain has many subdomains, which can be used to hide the real domain.");
      caution = true;
    }
    score = Math.max(0, Math.min(100, score));
    let risk = "safe";
    if (danger || score >= 60) risk = "danger";
    else if (caution || score >= 20) risk = "caution";
    if (risk === "safe") {
      score = trusted ? Math.min(score, 5) : Math.min(score, 15);
      if (!trusted) reasons.push("No known risk indicators were found; still, be careful if you are using this site for the first time.");
    } else if (risk === "caution") {
      score = Math.max(25, Math.min(score, 59));
    } else {
      score = Math.max(60, score);
    }
    const verdict = risk === "safe" ? "SAFE \u2014 No known risk indicators found" : risk === "caution" ? "CAUTION \u2014 This site shows suspicious signs; check it before connecting your wallet" : "UNSAFE \u2014 Do not connect your wallet to this site";
    const uniqWhy = [...new Set(whyParts)];
    const why = risk === "safe" ? trusted ? "This site is on the list of known trusted services and shows no risk indicators." : "No known risk indicators were found on this site." : "This site does not look trustworthy because " + joinEn(uniqWhy) + (uniqWhy.length > 1 ? " were detected." : " was detected.");
    return { ok: true, risk, score, verdict, why, reasons, normalizedHost: host };
  }
  function joinEn(parts) {
    if (parts.length === 0) return "suspicious signs";
    if (parts.length === 1) return parts[0];
    return parts.slice(0, -1).join(", ") + " and " + parts[parts.length - 1];
  }
  function decodePunyHost(host) {
    return host.split(".").map((l) => l.startsWith("xn--") ? decodePunyLabel(l.slice(4)) : l).join(".");
  }
  function decodePunyLabel(input) {
    const base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700;
    let n = 128, i = 0, bias = 72;
    const out = [];
    const basic = input.lastIndexOf("-");
    let idx = 0;
    if (basic > 0) {
      for (let j = 0; j < basic; j++) out.push(input.charCodeAt(j));
      idx = basic + 1;
    }
    const adapt = (delta, numPoints, first) => {
      delta = first ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / numPoints);
      let k = 0;
      while (delta > (base - tmin) * tmax >> 1) {
        delta = Math.floor(delta / (base - tmin));
        k += base;
      }
      return k + Math.floor((base - tmin + 1) * delta / (delta + skew));
    };
    const digit = (c) => {
      const code = c.charCodeAt(0);
      if (code >= 48 && code <= 57) return code - 22;
      if (code >= 65 && code <= 90) return code - 65;
      if (code >= 97 && code <= 122) return code - 97;
      return base;
    };
    try {
      while (idx < input.length) {
        const oldi = i;
        let w = 1;
        for (let k = base; ; k += base) {
          if (idx >= input.length) return input;
          const d = digit(input[idx++]);
          i += d * w;
          const t = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias;
          if (d < t) break;
          w *= base - t;
        }
        const len = out.length + 1;
        bias = adapt(i - oldi, len, oldi === 0);
        n += Math.floor(i / len);
        i %= len;
        out.splice(i, 0, n);
        i++;
      }
      return String.fromCodePoint(...out);
    } catch {
      return input;
    }
  }
  var MAX_UINT_HEX = "f".repeat(64);
  var MAX_UINT_DEC = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
  function hexToUtf8(hex) {
    const h = hex.replace(/^0x/i, "");
    if (!/^[0-9a-f]*$/i.test(h) || h.length % 2 !== 0) return null;
    try {
      const bytes = Uint8Array.from(h.match(/../g)?.map((b) => parseInt(b, 16)) ?? []);
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    } catch {
      return null;
    }
  }
  function tryJson(s) {
    try {
      return JSON.parse(s);
    } catch {
      return null;
    }
  }
  function hostOf(s) {
    if (!s) return "";
    try {
      return new URL(/^[a-z]+:\/\//i.test(s) ? s : "https://" + s).hostname.toLowerCase();
    } catch {
      return s.toLowerCase();
    }
  }
  function checkSignature(methodInput, payloadInput, originInput) {
    const method = typeof methodInput === "string" ? methodInput.trim() : "";
    const m = method.toLowerCase();
    const origin = typeof originInput === "string" ? originInput.trim() : "";
    let payload = typeof payloadInput === "string" ? payloadInput : payloadInput !== void 0 && payloadInput !== null ? JSON.stringify(payloadInput) : "";
    payload = payload.trim();
    const reasons = [];
    let risk = "safe";
    let detectedType = "Unknown";
    let purpose = "";
    const danger = (r) => {
      risk = "danger";
      reasons.push(r);
    };
    const caution = (r) => {
      if (risk !== "danger") risk = "caution";
      reasons.push(r);
    };
    let text = payload;
    let isHex = /^0x[0-9a-f]*$/i.test(payload);
    if (isHex) {
      const decoded = hexToUtf8(payload);
      if (decoded && /^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]*$/.test(decoded) && /[a-z]{3}/i.test(decoded)) {
        text = decoded;
        isHex = false;
      }
    }
    let typed = null;
    let parsed = tryJson(text);
    if (Array.isArray(parsed)) {
      for (const el of parsed) {
        const obj = typeof el === "string" ? tryJson(el) : el;
        if (obj && typeof obj === "object" && (obj.types || obj.primaryType || obj.domain)) {
          typed = obj;
          break;
        }
      }
    } else if (parsed && typeof parsed === "object" && (parsed.types || parsed.primaryType || parsed.domain)) {
      typed = parsed;
    }
    if (!typed && Array.isArray(parsed)) {
      const msg = parsed.find((el) => typeof el === "string" && !/^0x[0-9a-f]{40}$/i.test(el));
      if (typeof msg === "string") {
        text = msg;
        if (/^0x[0-9a-f]*$/i.test(msg)) {
          const d = hexToUtf8(msg);
          if (d) text = d;
        }
      }
    }
    const lowerAll = (text + " " + (typed ? JSON.stringify(typed) : "")).toLowerCase();
    const isTypedMethod = m.startsWith("eth_signtypeddata");
    if (m === "eth_sign") {
      detectedType = "eth_sign (blind hash signature)";
      danger("eth_sign asks you to sign a raw 32-byte hash whose content is not shown; this hash could be a transaction, an approval or an order.");
      purpose = "This signature signs raw data whose meaning is not shown; malicious sites can use it to take over your assets.";
    }
    if (typed) {
      const primary = String(typed.primaryType ?? "");
      const typesStr = JSON.stringify(typed.types ?? {}).toLowerCase();
      const msgStr = JSON.stringify(typed.message ?? {}).toLowerCase();
      const domain = typed.domain ?? {};
      detectedType = "EIP-712 typed data" + (primary ? " \xB7 " + primary : "");
      const permitLike = /permit/i.test(primary) || /"permit/.test(typesStr) || /permit2|permitbatch|permitsingle|permittransferfrom/.test(lowerAll);
      if (permitLike) {
        danger("EIP-712 '" + (primary || "Permit") + "' permission: this signature grants a spending allowance; your tokens could be withdrawn by the address chosen by whoever receives the signature.");
        purpose = "This signature allows another address to spend your tokens on your behalf (Permit / Permit2).";
      }
      const seaport = /seaport|ordercomponents|consideration/i.test(primary + typesStr) || /seaport/.test(String(domain.name ?? "").toLowerCase());
      if (seaport) {
        const cons = typed.message?.consideration;
        const offer = typed.message?.offer;
        const zeroCons = Array.isArray(cons) && (cons.length === 0 || cons.every((c) => {
          const a = String(c?.startAmount ?? c?.endAmount ?? "0");
          return a === "0";
        }));
        if (zeroCons || !Array.isArray(cons)) {
          danger("Seaport/NFT order: nothing is offered to you in return (consideration); your NFTs could be transferred away for free.");
        } else {
          caution("Seaport/NFT order signature: carefully check the items you will receive in return and the recipients.");
        }
        purpose = "This signature creates an NFT/token sale or transfer order (Seaport order)" + (Array.isArray(offer) ? " (" + offer.length + " offered item" + (offer.length === 1 ? "" : "s") + ")" : "") + ".";
      }
      if (/setapprovalforall/.test(lowerAll)) {
        danger("setApprovalForAll: grants full control over all of your NFTs in the collection.");
        purpose = "This signature grants approval for all of your NFTs in a collection.";
      }
      if (/delegatebysig|eip-?7702|authorization/.test(lowerAll) || /delegation/i.test(primary)) {
        danger("DelegateBySig / EIP-7702 authorization: can hand over your account's code/authority to another contract.");
        purpose = "This signature delegates your account's authority to another contract (delegation).";
      }
      const unlimited = lowerAll.includes(MAX_UINT_HEX) || lowerAll.includes(MAX_UINT_DEC) || /"allowed"\s*:\s*true/.test(msgStr) && /approvalforall/.test(lowerAll);
      if (unlimited) {
        danger("An unlimited (uint256.max) spending limit is requested.");
      }
      if (risk !== "danger") {
        const hasSpendFields = /"(spender|operator|allowed|delegate|to)"\s*:/.test(typesStr + msgStr) || typed.message?.spender || typed.message?.operator;
        if (hasSpendFields || domain.verifyingContract) {
          caution("Unrecognized EIP-712 data; it contains spender/operator/verifyingContract fields and may be an approval or transfer authorization.");
          if (!purpose) purpose = "This signature is structured data whose content is not fully recognized; it may be a spending approval or an order.";
        } else {
          caution("Unrecognized EIP-712 typed data; review the fields before signing.");
          if (!purpose) purpose = "This signature signs structured (EIP-712) data; its purpose could not be determined with certainty.";
        }
      }
      const dName = String(domain.name ?? "");
      const dHost = hostOf(dName.includes(".") ? dName : "");
      const oHost = hostOf(origin);
      if (oHost) {
        const oBase = baseDomain(oHost);
        const nameFlat = dName.toLowerCase().replace(/[^a-z0-9]/g, "");
        const brandOfOrigin = oBase.split(".")[0];
        if (dHost && baseDomain(dHost) !== oBase) {
          caution("The EIP-712 domain name '" + dName + "' does not match the requesting site '" + oHost + "'.");
        } else if (!dHost && dName && brandOfOrigin && !nameFlat.includes(brandOfOrigin) && !brandOfOrigin.includes(nameFlat)) {
          caution("The EIP-712 domain.name '" + dName + "' may not match the requesting site '" + oHost + "'.");
        }
        const site = checkSite(oHost);
        if (site.risk !== "safe") reasons.push("Requesting site (" + oHost + "): " + site.why);
        if (site.risk === "danger") risk = "danger";
        else if (site.risk === "caution" && risk === "safe") risk = "caution";
      }
    } else if (m !== "eth_sign") {
      const isSiwe = /wants you to sign in with your (ethereum|bnb|smart) account/i.test(text);
      const spending = /permit|approve|approval|allowance|setapprovalforall|seaport|order|delegate|transfer|withdraw|spend/i.test(text);
      if (isHex) {
        detectedType = "Raw hex data";
        caution("Unrecognized hex data: its content cannot be read; this may be a blind signature.");
        purpose = "The content of this signature is not readable text; you cannot see what you are signing.";
      } else if (isSiwe && !spending) {
        detectedType = "SIWE login signature (EIP-4361)";
        reasons.push("Standard 'Sign-In with Ethereum' login message; it contains no spending, approval or order fields.");
        purpose = "This signature only proves that you are signing in to the site; it does not transfer any assets or grant any spending approval.";
        const uriM = text.match(/URI:\s*(\S+)/i);
        const oHost = hostOf(origin);
        if (uriM && oHost && baseDomain(hostOf(uriM[1])) !== baseDomain(oHost)) {
          caution("The URI in the login message (" + uriM[1] + ") does not match the requesting site (" + oHost + ").");
        }
      } else if (spending) {
        detectedType = "Text signature containing spending/approval terms";
        danger("The signature text contains approval, permission, transfer or order wording.");
        purpose = "This signature text may amount to a spending approval or transfer authorization.";
      } else if (/0x[0-9a-f]{64}/i.test(text) && !/nonce/i.test(text)) {
        detectedType = "Text signature containing a hash";
        caution("The text contains a raw 32-byte hash; it is unclear what it represents.");
        purpose = "This signature contains a hash whose meaning is unclear.";
      } else if (text && (m === "personal_sign" || m === "" || m === "eth_personal_sign")) {
        detectedType = "Plain-text personal_sign";
        reasons.push("Plain-text signature; it contains no spending, approval or order fields" + (/nonce|login|sign in|giriş|oturum/i.test(text) ? " (login/nonce message)" : "") + ".");
        purpose = "This signature signs a plain text message; it is usually used for login or proof of ownership and does not move your assets.";
      } else if (!text) {
        detectedType = "Empty content";
        caution("The signature content is empty.");
        purpose = "No signature content was provided.";
      } else {
        detectedType = method || "Unknown method";
        caution("Unrecognized signature method or content.");
        purpose = "The purpose of this signature could not be determined with certainty.";
      }
      if (isTypedMethod && !typed && text) {
        detectedType = "EIP-712 (could not be parsed)";
        caution("The typed data could not be parsed as JSON.");
      }
    }
    if (origin && !typed) {
      const site = checkSite(origin);
      if (site.risk !== "safe") {
        reasons.push("Requesting site (" + site.normalizedHost + "): " + site.why);
        if (site.risk === "danger") risk = "danger";
        else if (risk === "safe") risk = "caution";
      }
    }
    if (!purpose) purpose = "The purpose of this signature could not be determined.";
    const verdict = risk === "safe" ? "SAFE \u2014 This signature poses no risk to your assets" : risk === "caution" ? "CAUTION \u2014 Review the content of this signature carefully before approving it" : "UNSAFE \u2014 Do not approve this signature; it may hand over control of your assets";
    return { ok: true, risk, verdict, purpose, reasons: [...new Set(reasons)], detectedType };
  }
  return __toCommonJS(security_guard_exports);
})();
