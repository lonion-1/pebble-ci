#!/usr/bin/env python3
import io, json, math, os, subprocess, sys, time, traceback, urllib.request

CAND = sys.argv[1]
OUT = os.path.abspath("out")
os.makedirs(OUT, exist_ok=True)
ID64 = 0x9E3779B97F4A7C15
BITS64 = format(ID64, "064b")
R = {"candidate": CAND, "id64_hex": format(ID64, "016x"), "attacks": {},
     "install": {}, "license": {}, "model_bytes": None, "error": None}

def run(cmd, timeout=1200, cwd=None):
    t = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
    return {"rc": p.returncode, "sec": round(time.time() - t, 1),
            "tail": (p.stdout + p.stderr)[-1500:]}

def pip(*pkgs, index=None):
    cmd = [sys.executable, "-m", "pip", "install", "-q", "--no-input"]
    if index:
        cmd += ["--index-url", index]
    return run(cmd + list(pkgs), timeout=1500)

def fetch_license(name, url):
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            txt = r.read().decode("utf-8", "ignore")
        R["license"][name] = {"url": url, "mit": "MIT License" in txt,
                              "head": txt.strip().splitlines()[:2]}
    except Exception as e:
        R["license"][name] = {"url": url, "error": str(e)[:200]}

def load_image():
    from PIL import Image
    try:
        req = urllib.request.Request("https://picsum.photos/seed/bench7/1080/1350",
                                     headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=60) as r:
            img = Image.open(io.BytesIO(r.read())).convert("RGB")
        R["image_source"] = "picsum seed bench7 1080x1350"
        return img
    except Exception as e:
        R["image_source"] = f"synthetic fallback ({e})"
        import numpy as np
        rng = np.random.default_rng(7)
        a = rng.normal(128, 40, (1350, 1080, 3))
        for c in range(3):
            a[:, :, c] += np.linspace(0, 60, 1080)[None, :]
        return Image.fromarray(a.clip(0, 255).astype("uint8"))

def attacks(img):
    from PIL import Image
    def jpg(im, q):
        b = io.BytesIO(); im.save(b, "JPEG", quality=q)
        return Image.open(io.BytesIO(b.getvalue())).convert("RGB")
    w, h = img.size
    return {
        "none": img,
        "jpeg_q92": jpg(img, 92),
        "jpeg_q75": jpg(img, 75),
        "resize50": img.resize((w // 2, h // 2), Image.LANCZOS),
        "crop80": img.crop((int(w * .1), int(h * .1), int(w * .9), int(h * .9))),
        "screenshot_sim": jpg(img.resize((int(w * .75), int(h * .75)), Image.LANCZOS), 80),
    }

def psnr_ssim(a, b):
    import numpy as np
    x = np.asarray(a, dtype=np.float64); y = np.asarray(b, dtype=np.float64)
    if x.shape != y.shape:
        return None, None
    mse = float(np.mean((x - y) ** 2))
    psnr = 99.0 if mse == 0 else 10 * math.log10(255 ** 2 / mse)
    mx, my = x.mean(), y.mean()
    vx, vy = x.var(), y.var(); cxy = float(np.mean((x - mx) * (y - my)))
    ssim = ((2 * mx * my + 6.5025) * (2 * cxy + 58.5225) /
            ((mx ** 2 + my ** 2 + 6.5025) * (vx + vy + 58.5225)))
    return round(psnr, 2), round(float(ssim), 4)

def score(name, expected_bits, got_bits, sec, extra=None):
    if got_bits is None:
        R["attacks"][name] = {"decoded": None, "exact": False, "bit_acc": None,
                              "decode_sec": round(sec, 3), "extra": extra}
        return
    n = min(len(expected_bits), len(got_bits))
    acc = sum(1 for i in range(n) if expected_bits[i] == got_bits[i]) / n if n else 0
    R["attacks"][name] = {"decoded": got_bits, "exact": got_bits == expected_bits,
                          "bit_acc": round(acc, 4), "decode_sec": round(sec, 3),
                          "extra": extra}

def finish():
    with open(f"{OUT}/result.json", "w") as f:
        json.dump(R, f, indent=1)
    print("status ok")

def torch_cpu(tv="2.5.1", tvv="0.20.1"):
    R["install"]["torch"] = pip(f"torch=={tv}", f"torchvision=={tvv}",
                                index="https://download.pytorch.org/whl/cpu")
    R["install"]["base"] = pip("pillow", "numpy")

try:
    if CAND == "a":  # TrustMark Q BCH_4, payload 68 = 4 ver + 64 id
        fetch_license("code_weights", "https://raw.githubusercontent.com/adobe/trustmark/main/LICENSE")
        torch_cpu()
        R["install"]["pkg"] = pip("trustmark")
        from trustmark import TrustMark
        img = load_image()
        payload = "0001" + BITS64
        R["payload_bits"] = 68
        t = time.time()
        tm = TrustMark(verbose=False, model_type="Q",
                       encoding_type=TrustMark.Encoding.BCH_4)
        R["model_load_sec"] = round(time.time() - t, 1)
        cache = os.path.expanduser("~/.cache")
        R["model_bytes"] = sum(os.path.getsize(os.path.join(d, f))
                               for d, _, fs in os.walk(cache) for f in fs) or None
        t = time.time(); wm = tm.encode(img, payload, MODE='binary'); R["embed_sec"] = round(time.time() - t, 3)
        R["psnr"], R["ssim"] = psnr_ssim(img, wm)
        for name, im in attacks(wm).items():
            t = time.time()
            try:
                secret, present, schema = tm.decode(im, MODE="binary")
                score(name, payload, str(secret), time.time() - t,
                      {"present": bool(present), "schema": str(schema)})
            except Exception as e:
                score(name, payload, None, time.time() - t, {"err": str(e)[:300]})

    elif CAND == "b":  # PixelSeal 256 bit = id64 x4
        fetch_license("code_weights", "https://raw.githubusercontent.com/facebookresearch/videoseal/main/LICENSE")
        torch_cpu("2.7.1", "0.22.1")
        R["install"]["clone"] = run(["git","clone","-q","--depth","1","https://github.com/facebookresearch/videoseal","vs"])
        sys.path.insert(0, "vs")
        import shutil
        for d in ("configs", "cards"):
            if os.path.isdir(f"vs/{d}") and not os.path.isdir(f"vs/videoseal/{d}"):
                shutil.copytree(f"vs/{d}", f"vs/videoseal/{d}")
        R["install"]["deps"] = pip("requests", "omegaconf", "einops", "timm", "av", "opencv-python-headless", "pycocotools", "scikit-image", "matplotlib", "decord")
        import torch, videoseal
        import torchvision.transforms as T
        from PIL import Image
        img = load_image()
        payload = BITS64 * 4
        R["payload_bits"] = 256
        t = time.time(); model = videoseal.load("pixelseal"); model.eval()
        R["model_load_sec"] = round(time.time() - t, 1)
        for root in [os.path.expanduser("~/.cache"), "."]:
            sz = sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(root)
                     for f in fs if f.endswith((".pth", ".pt")))
            if sz:
                R["model_bytes"] = sz; break
        msg = torch.tensor([[int(c) for c in payload]], dtype=torch.float32)
        x = T.ToTensor()(img).unsqueeze(0)
        t = time.time()
        with torch.no_grad():
            out = model.embed(x, msg)
        R["embed_sec"] = round(time.time() - t, 3)
        wm = T.ToPILImage()(out["imgs_w"][0].clamp(0, 1))
        R["psnr"], R["ssim"] = psnr_ssim(img, wm)
        for name, im in attacks(wm).items():
            t = time.time()
            try:
                with torch.no_grad():
                    det = model.detect(T.ToTensor()(im).unsqueeze(0))
                bits = "".join("1" if v > 0 else "0" for v in det["preds"][0, 1:].tolist())
                votes = "".join("1" if sum(int(bits[i + 64 * k]) for k in range(4)) >= 2 else "0"
                                for i in range(64))
                score(name, payload, bits, time.time() - t,
                      {"id64_majority_exact": votes == BITS64,
                       "id64_majority_acc": round(sum(a == b for a, b in zip(votes, BITS64)) / 64, 4),
                       "detect_logit": float(det["preds"][0, 0])})
            except Exception as e:
                score(name, payload, None, time.time() - t, {"err": str(e)[:300]})

    elif CAND == "c":  # WAM MIT checkpoint, 32 bit
        fetch_license("code", "https://raw.githubusercontent.com/facebookresearch/watermark-anything/main/LICENSE")
        torch_cpu()
        R["install"]["clone"] = run(["git", "clone", "-q", "--depth", "1",
                                     "https://github.com/facebookresearch/watermark-anything", "wam"])
        R["install"]["weights"] = run(["wget", "-q",
            "https://dl.fbaipublicfiles.com/watermark_anything/wam_mit.pth",
            "-P", "wam/checkpoints/"], timeout=900)
        R["install"]["deps"] = pip("scikit-learn", "opencv-python-headless", "omegaconf", "einops", "matplotlib", "scikit-image")
        ck = "wam/checkpoints/wam_mit.pth"
        R["model_bytes"] = os.path.getsize(ck) if os.path.exists(ck) else None
        R["weights_note"] = "wam_mit.pth SA-1B MIT; COCO checkpoint not used"
        sys.path.insert(0, "wam")
        import torch
        import torch.nn.functional as F
        from watermark_anything.data.metrics import msg_predict_inference
        from notebooks.inference_utils import (load_model_from_checkpoint,
            default_transform, unnormalize_img)
        from PIL import Image
        import torchvision.transforms as T
        img = load_image()
        payload = BITS64[:32]
        R["payload_bits"] = 32
        t = time.time()
        os.chdir("wam")
        wam = load_model_from_checkpoint("checkpoints/params.json", "checkpoints/wam_mit.pth").eval()
        R["model_load_sec"] = round(time.time() - t, 1)
        x = default_transform(img).unsqueeze(0)
        msg = torch.tensor([[int(c) for c in payload]], dtype=torch.float32)
        t = time.time()
        with torch.no_grad():
            out = wam.embed(x, msg)
        R["embed_sec"] = round(time.time() - t, 3)
        wm = T.ToPILImage()(unnormalize_img(out["imgs_w"])[0].clamp(0, 1))
        R["native_size"] = list(wm.size)
        R["psnr"], R["ssim"] = psnr_ssim(img.resize(wm.size), wm)
        for name, im in attacks(wm).items():
            t = time.time()
            try:
                with torch.no_grad():
                    preds = wam.detect(default_transform(im).unsqueeze(0))["preds"]
                mask = F.sigmoid(preds[:, 0, :, :])
                pred = msg_predict_inference(preds[:, 1:, :, :], mask)
                bits = "".join("1" if float(v) > 0.5 else "0" for v in pred[0])
                score(name, payload, bits, time.time() - t,
                      {"mask_mean": round(float(mask.mean()), 4)})
            except Exception as e:
                score(name, payload, None, time.time() - t, {"err": str(e)[:300]})

    elif CAND == "d":  # invisible-watermark dwtDct / dwtDctSvd / rivaGan
        fetch_license("code", "https://raw.githubusercontent.com/ShieldMnt/invisible-watermark/main/LICENSE")
        R["install"]["base"] = pip("pillow", "numpy", "opencv-python-headless",
                                   "invisible-watermark", "onnxruntime")
        import cv2, numpy as np
        from imwatermark import WatermarkEncoder, WatermarkDecoder
        img = load_image()
        bgr = cv2.cvtColor(np.asarray(img), cv2.COLOR_RGB2BGR)
        R["methods"] = {}
        for method, nbytes in [("dwtDct", 8), ("dwtDctSvd", 8), ("rivaGan", 4)]:
            sub = {"payload_bits": nbytes * 8, "attacks": {}}
            payload = BITS64[:nbytes * 8]
            data = ID64.to_bytes(8, "big")[:nbytes]
            try:
                enc = WatermarkEncoder()
                if method == "rivaGan":
                    enc.loadModel()
                enc.set_watermark("bytes", data)
                t = time.time(); wm_bgr = enc.encode(bgr.copy(), method)
                sub["embed_sec"] = round(time.time() - t, 3)
                from PIL import Image
                wm = Image.fromarray(cv2.cvtColor(wm_bgr, cv2.COLOR_BGR2RGB))
                sub["psnr"], sub["ssim"] = psnr_ssim(img, wm)
                for name, im in attacks(wm).items():
                    t = time.time()
                    try:
                        dec = WatermarkDecoder("bytes", nbytes * 8)
                        if method == "rivaGan":
                            dec.loadModel()
                        got = dec.decode(cv2.cvtColor(np.asarray(im), cv2.COLOR_RGB2BGR), method)
                        bits = "".join(format(b, "08b") for b in got) if got else None
                        n = nbytes * 8
                        sub["attacks"][name] = {
                            "decoded": bits, "exact": bits == payload,
                            "bit_acc": round(sum(a == b for a, b in zip(bits or "", payload)) / n, 4) if bits else None,
                            "decode_sec": round(time.time() - t, 3)}
                    except Exception as e:
                        sub["attacks"][name] = {"decoded": None, "exact": False,
                            "bit_acc": None, "err": str(e)[:300]}
            except Exception as e:
                sub["error"] = f"{type(e).__name__}: {e}"[:500]
            R["methods"][method] = sub
        R["payload_bits"] = 64
        R["attacks"] = R["methods"].get("dwtDct", {}).get("attacks", {})

    elif CAND == "e":  # StegaStamp legacy TF
        fetch_license("code", "https://raw.githubusercontent.com/tancik/StegaStamp/master/LICENSE")
        R["payload_bits"] = 56
        R["install"]["base"] = pip("pillow", "numpy")
        R["install"]["clone"] = run(["git", "clone", "-q", "--depth", "1",
                                     "https://github.com/tancik/StegaStamp", "ss"])
        R["install"]["tf"] = pip("tensorflow-cpu==2.15.0", "bchlib")
        img = load_image().resize((400, 400))
        img.save("cover.png")
        secret = format(ID64, "016x")[:7]
        R["secret"] = secret
        enc = run([sys.executable, "ss/encode_image.py", "ss/saved_models/stegastamp_pretrained",
                   "--image", "cover.png", "--secret", secret, "--save_dir", "ssout"],
                  timeout=600)
        R["encode_attempt"] = enc
        if enc["rc"] == 0 and os.path.isdir("ssout"):
            from PIL import Image
            files = [os.path.join("ssout", f) for f in os.listdir("ssout")]
            if files:
                wm = Image.open(files[0]).convert("RGB")
                R["psnr"], R["ssim"] = psnr_ssim(img.resize(wm.size), wm)
                for name, im in attacks(wm).items():
                    im.save("atk.png")
                    t = time.time()
                    dec = run([sys.executable, "ss/decode_image.py",
                               "ss/saved_models/stegastamp_pretrained",
                               "--image", "atk.png"], timeout=300)
                    ok = secret in (dec["tail"] or "")
                    R["attacks"][name] = {"decoded_text_found": ok, "exact": ok,
                        "bit_acc": None, "decode_sec": round(time.time() - t, 3),
                        "rc": dec["rc"], "tail": dec["tail"][-400:]}
        else:
            R["error"] = "encode failed; see encode_attempt tail"

except Exception:
    R["error"] = traceback.format_exc()[-2500:]

finish()
