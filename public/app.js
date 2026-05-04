const $ = (id) => document.getElementById(id);

const plainInput = $("plainInput");
const algorithm = $("algorithm");
const caesarShift = $("caesarShift");
const caesarWrap = $("caesarWrap");
const passphraseWrap = $("passphraseWrap");
const passphrase = $("passphrase");
const rsaHint = $("rsaHint");
const btnEncrypt = $("btnEncrypt");
const btnDecrypt = $("btnDecrypt");
const btnHash = $("btnHash");
const btnLoadOutput = $("btnLoadOutput");
const btnCopy = $("btnCopy");
const output = $("output");
const errorMsg = $("errorMsg");

function showError(msg) {
  if (msg) {
    errorMsg.textContent = msg;
    errorMsg.hidden = false;
  } else {
    errorMsg.hidden = true;
    errorMsg.textContent = "";
  }
}

function validateForCrypto(mode) {
  const text = plainInput.value;
  const algo = algorithm.value;

  if (!text.trim()) {
    return "Please enter some text.";
  }
  if (mode === "hash") {
    return null;
  }
  if (!algo) {
    return "Please select an encryption method.";
  }
  if (algo === "sha256") {
    return "SHA-256 is hashing only — use “Compute SHA-256”.";
  }
  return null;
}

function updateUiForAlgorithm() {
  const algo = algorithm.value;
  caesarWrap.hidden = algo !== "caesar";
  const sym = algo === "aes" || algo === "tripledes";
  passphraseWrap.hidden = !sym;
  rsaHint.hidden = algo !== "rsa";
  const isHash = algo === "sha256";
  btnEncrypt.disabled = isHash;
  btnDecrypt.disabled = isHash;
  btnHash.disabled = false;
}

algorithm.addEventListener("change", updateUiForAlgorithm);
updateUiForAlgorithm();

async function callApi(body) {
  const res = await fetch("/api/crypto", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data.result;
}

async function run(mode) {
  showError("");
  const err = validateForCrypto(mode);
  if (err) {
    showError(err);
    return;
  }
  const algo = algorithm.value;
  try {
    const result = await callApi({
      mode,
      algorithm: algo,
      text: plainInput.value,
      caesarShift: caesarShift.value,
      passphrase: passphrase.value,
    });
    output.value = result;
  } catch (e) {
    showError(e.message || String(e));
  }
}

btnEncrypt.addEventListener("click", () => run("encrypt"));
btnDecrypt.addEventListener("click", () => run("decrypt"));
btnLoadOutput.addEventListener("click", () => {
  showError("");
  const t = output.value;
  if (!t.trim()) {
    showError("Nothing in output to load.");
    return;
  }
  plainInput.value = t.trim();
  plainInput.focus();
});
btnHash.addEventListener("click", () => {
  algorithm.value = "sha256";
  updateUiForAlgorithm();
  run("hash");
});

btnCopy.addEventListener("click", async () => {
  const t = output.value;
  if (!t) return;
  try {
    await navigator.clipboard.writeText(t);
    btnCopy.textContent = "Copied";
    setTimeout(() => {
      btnCopy.textContent = "Copy";
    }, 1500);
  } catch {
    output.select();
    document.execCommand("copy");
  }
});
