import psutil
import subprocess


def verificar_firewall():
    """Verifica o estado do Firewall do Windows."""
    try:
        resultado = subprocess.run(
            ["netsh", "advfirewall", "show", "allprofiles", "state"],
            capture_output=True,
            text=True,
            encoding="cp850"
        )

        texto = resultado.stdout.upper()

        if "ON" in texto:
            return "ATIVO"
        elif "OFF" in texto:
            return "INATIVO"
        else:
            return "NÃO FOI POSSÍVEL IDENTIFICAR"

    except Exception as erro:
        return f"Erro ao verificar firewall: {erro}"


def formatar_gb(valor):
    """Converte bytes para GB."""
    return valor / (1024 ** 3)


def verificar_discos():
    """Lista as unidades de armazenamento do computador."""

    discos = []

    for particao in psutil.disk_partitions():
        try:
            uso = psutil.disk_usage(particao.mountpoint)

            discos.append({
                "unidade": particao.device,
                "total": formatar_gb(uso.total),
                "usado": formatar_gb(uso.used),
                "livre": formatar_gb(uso.free)
            })

        except PermissionError:
            pass

    return discos


def main():

    print("=" * 50)
    print("      DIAGNÓSTICO DO COMPUTADOR")
    print("=" * 50)

    # Firewall
    firewall = verificar_firewall()

    print("\n[ FIREWALL ]")
    print(f"Status: {firewall}")

    # Discos
    discos = verificar_discos()

    print("\n[ UNIDADES DE ARMAZENAMENTO ]")

    encontrou_c = False

    for disco in discos:

        print(f"\nUnidade: {disco['unidade']}")
        print(f"Espaço total : {disco['total']:.2f} GB")
        print(f"Espaço usado : {disco['usado']:.2f} GB")
        print(f"Espaço livre : {disco['livre']:.2f} GB")

        if disco["unidade"].upper().startswith("C:"):
            encontrou_c = True

    if not encontrou_c:
        print("\nA unidade C: não foi encontrada.")

    print("\n" + "=" * 50)
    print("Diagnóstico concluído.")
    print("=" * 50)


if __name__ == "__main__":
    main()

input("\nPressione ENTER para fechar...")