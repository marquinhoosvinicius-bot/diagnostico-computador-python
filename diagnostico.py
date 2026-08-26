import json
import socket
import subprocess
import psutil


def testar_conexao_porta(host, porta, timeout=3):
    """Testa a conectividade TCP em um host e porta específicos usando Sockets."""
    try:
        with socket.create_connection((host, porta), timeout=timeout):
            return True, "CONEXÃO BEM-SUCEDIDA"
    except socket.timeout:
        return False, "TIMEOUT (Sem resposta)"
    except ConnectionRefusedError:
        return False, "CONEXÃO RECUSADA (Porta fechada/bloqueada)"
    except socket.gaierror:
        return False, "ENDEREÇO/HOST INVÁLIDO"
    except Exception as erro:
        return False, f"FALHA: {erro}"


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


def verificar_antivirus():
    """Detecta antivírus registrados no Windows Security Center."""
    try:
        comando = [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-CimInstance -Namespace root/SecurityCenter2 "
            "-ClassName AntiVirusProduct | "
            "Select-Object displayName, productState | "
            "ConvertTo-Json -Compress"
        ]

        resultado = subprocess.run(
            comando,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore"
        )

        if resultado.returncode != 0 or not resultado.stdout.strip():
            return []

        dados = json.loads(resultado.stdout)

        if isinstance(dados, dict):
            dados = [dados]

        antivirus = []

        for produto in dados:
            nome = produto.get("displayName", "Desconhecido")
            estado = produto.get("productState", 0)

            antivirus.append({
                "nome": nome,
                "estado": estado
            })

        return antivirus

    except Exception as erro:
        return [{
            "nome": f"Erro ao verificar antivírus: {erro}",
            "estado": 0
        }]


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

        except (PermissionError, OSError):
            pass

    return discos


def verificar_memoria():
    """Obtém informações da memória RAM."""
    memoria = psutil.virtual_memory()

    return {
        "total": formatar_gb(memoria.total),
        "usado": formatar_gb(memoria.used),
        "livre": formatar_gb(memoria.available),
        "percentual": memoria.percent
    }


def verificar_processador():
    """Obtém informações do processador."""
    return {
        "nome": subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-CimInstance Win32_Processor).Name"
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore"
        ).stdout.strip(),

        "nucleos": psutil.cpu_count(logical=False),
        "threads": psutil.cpu_count(logical=True),
        "uso": psutil.cpu_percent(interval=1)
    }


def main():
    print("=" * 55)
    print("         DIAGNÓSTICO DO COMPUTADOR")
    print("=" * 55)

    # --------------------------------------------------
    # FIREWALL
    # --------------------------------------------------
    firewall = verificar_firewall()
    print("\n[ FIREWALL ]")
    print(f"Status: {firewall}")

    # --------------------------------------------------
    # ANTIVÍRUS
    # --------------------------------------------------
    antivirus = verificar_antivirus()
    print("\n[ ANTIVÍRUS ]")

    if antivirus:
        for produto in antivirus:
            print(f"Antivírus: {produto['nome']}")
            print(f"Estado registrado: {produto['estado']}")
    else:
        print("Nenhum antivírus registrado no Windows foi encontrado.")

    # --------------------------------------------------
    # DISCOS
    # --------------------------------------------------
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

    # --------------------------------------------------
    # MEMÓRIA RAM
    # --------------------------------------------------
    memoria = verificar_memoria()
    print("\n[ MEMÓRIA RAM ]")
    print(f"Memória total     : {memoria['total']:.2f} GB")
    print(f"Memória utilizada : {memoria['usado']:.2f} GB")
    print(f"Memória disponível: {memoria['livre']:.2f} GB")
    print(f"Uso da memória    : {memoria['percentual']:.1f}%")

    # --------------------------------------------------
    # PROCESSADOR
    # --------------------------------------------------
    processador = verificar_processador()
    print("\n[ PROCESSADOR ]")
    print(f"Modelo           : {processador['nome']}")
    print(f"Núcleos físicos  : {processador['nucleos']}")
    print(f"Threads          : {processador['threads']}")
    print(f"Uso atual        : {processador['uso']:.1f}%")

    # --------------------------------------------------
    # TESTE DE COMUNICAÇÃO DE PORTAS (PADRÃO)
    # --------------------------------------------------
    print("\n[ TESTE RÁPIDO DE PORTAS (LOCALHOST / GOOGLE) ]")
    host_padrao = "google.com"
    
    for porta in [22, 443]:
        sucesso, msg = testar_conexao_porta(host_padrao, porta)
        status = "ABERTA / ACESSÍVEL" if sucesso else "FECHADA / BLOQUEADA"
        print(f"Porta {porta} ({host_padrao}): {status} - {msg}")

    # --------------------------------------------------
    # TESTE PERSONALIZADO DE REDE (OPCIONAL)
    # --------------------------------------------------
    print("\n" + "-" * 55)
    opcao = input("Deseja testar a conexão com um endereço/IP específico? (S/N): ").strip().upper()

    if opcao == "S":
        host_destino = input("Digite o endereço ou IP de destino: ").strip()

        if host_destino:
            print(f"\nTestando conectividade TCP para: {host_destino}")
            
            for porta in [22, 443]:
                sucesso, msg = testar_conexao_porta(host_destino, porta)
                status = "SUCESSO" if sucesso else "FALHA"
                print(f" -> Porta {porta}: [{status}] {msg}")
        else:
            print("Endereço inválido fornecido.")

    # --------------------------------------------------
    # FINAL
    # --------------------------------------------------
    print("\n" + "=" * 55)
    print("Diagnóstico concluído.")
    print("=" * 55)

    input("\nPressione ENTER para fechar...")


if __name__ == "__main__":
    main()