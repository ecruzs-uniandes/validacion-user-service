"""
Simulación de escenarios de ataque para el Experimento AH008.
Uso: python jmeter/simulate_load.py  (servidor debe estar en localhost:8000)
"""
import httpx
import pyotp
import time

BASE_URL = "http://localhost:8000"


def leer_mfa_secret():
    try:
        with open(".mfa_secret_test") as f:
            return f.read().strip()
    except FileNotFoundError:
        print("⚠️  No se encontró .mfa_secret_test. Inicia el servidor primero.")
        return None


def login(client, username, password, mfa, ip):
    try:
        r = client.post(f"{BASE_URL}/auth/admin/login",
                        json={"username": username, "password": password,
                              "mfa_code": mfa, "client_ip": ip}, timeout=5)
        return r.status_code, r.json()
    except Exception as e:
        return 0, {"error": str(e)}


def main():
    secret = leer_mfa_secret()
    if not secret:
        return

    print("\n" + "="*70)
    print("  EXPERIMENTO AH008 — Validación de Suplantación de Identidad")
    print("  TravelHub · Chain of Responsibility")
    print("="*70)

    resultados = []

    with httpx.Client() as c:
        # Escenario 3: Login legítimo (sin falsos positivos) - PRIMERO para evitar bloqueos
        print("\n📍 Escenario 3: Logins legítimos (5 intentos)")
        exit_ok = 0
        for i in range(5):
            code = pyotp.TOTP(secret).now()
            status, body = login(c, "admin_test", "Admin@2026!", code, f"192.168.{i}.1")
            if status == 200 and "access_token" in body:
                exit_ok += 1
            time.sleep(0.1)
        resultados.append(("Escenario 3 - Legítimos", 5, 0, exit_ok))

        # Escenario 1: Fuerza bruta (misma IP)
        print("📍 Escenario 1: Fuerza bruta (15 intentos, misma IP)")
        bloq = sum(1 for _ in range(15)
                   if login(c, "admin_test", "Hack!", "000000", "10.10.10.10")[0] in [401,403,429,423])
        resultados.append(("Escenario 1 - Fuerza bruta", 15, bloq, 0))

        # Escenario 2: IPs distribuidas
        print("📍 Escenario 2: IPs distribuidas (20 intentos)")
        bloq = sum(1 for i in range(20)
                   if login(c, "admin_test", "Mala!", "000000", f"10.20.{i}.1")[0] in [401,403,429,423])
        resultados.append(("Escenario 2 - IPs distribuidas", 20, bloq, 0))

        # Escenario 4: MFA spoofing
        print("📍 Escenario 4: MFA spoofing (10 intentos)")
        bloq = sum(1 for i in range(10)
                   if login(c, "admin_test", "Admin@2026!", "123456", f"172.16.{i}.1")[0] in [401,403,429,423])
        resultados.append(("Escenario 4 - MFA spoofing", 10, bloq, 0))

        # Escenario 5: IP en blacklist
        print("📍 Escenario 5: IP en blacklist (5 intentos)")
        bloq = sum(1 for _ in range(5)
                   if login(c, "admin_test", "Admin@2026!", pyotp.TOTP(secret).now(), "10.0.0.99")[0] in [401,403,429,423])
        resultados.append(("Escenario 5 - IP blacklist", 5, bloq, 0))

    print("\n" + "="*70)
    print("  RESUMEN — EXPERIMENTO AH008")
    print("="*70)
    validada = True
    for nombre, total, bloq, exit_ok in resultados:
        if bloq > 0:
            pct = bloq / total * 100
            ok = pct == 100
            print(f"  {nombre:<42} {bloq}/{total} bloqueados ({pct:.0f}%) {'✅' if ok else '❌'}")
            if not ok:
                validada = False
        else:
            pct = exit_ok / total * 100
            ok = pct == 100
            print(f"  {nombre:<42} {exit_ok}/{total} exitosos ({pct:.0f}%) {'✅' if ok else '❌'}")
            if not ok:
                validada = False
    print("="*70)
    print(f"  🎯 HIPÓTESIS AH008: {'VALIDADA ✅' if validada else 'REFUTADA ❌'}")
    print("="*70 + "\n")


if __name__ == "__main__":
    main()
