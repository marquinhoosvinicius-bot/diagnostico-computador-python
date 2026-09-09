import json
import socket
import subprocess
import psutil
import os
from datetime import datetime


# ============================================================
# TESTE DE CONEXÃO EM PORTA
# ============================================================

def testar_conexao_porta(host, porta, timeout=3):

    try:

        socket.create_connection(
            (host, porta),
            timeout=timeout
        )

        return {
            "status": "ABERTA",
            "mensagem": f"A porta {porta} está acessível."
        }

    except socket.timeout:

        return {
            "status": "TIMEOUT",
            "mensagem": f"Tempo esgotado ao testar a porta {porta}."
        }

    except ConnectionRefusedError:

        return {
            "status": "FECHADA",
            "mensagem": f"A porta {porta} recusou a conexão."
        }

    except socket.gaierror:

        return {
            "status": "ERRO DNS",
            "mensagem": f"Não foi possível resolver o endereço {host}."
        }

    except Exception as e:

        return {
            "status": "ERRO",
            "mensagem": str(e)
        }


# ============================================================
# FIREWALL
# ============================================================

def verificar_firewall():

    try:

        comando = (
            "Get-NetFirewallProfile | "
            "Select-Object Name, Enabled | "
            "ConvertTo-Json -Compress"
        )

        resultado = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                comando
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore"
        )

        if resultado.returncode != 0:

            return {
                "sucesso": False,
                "mensagem": "Não foi possível consultar o Firewall do Windows."
            }

        texto = resultado.stdout.strip()

        if not texto:

            return {
                "sucesso": False,
                "mensagem": "O Firewall não retornou informações."
            }

        dados = json.loads(texto)

        if isinstance(dados, dict):

            dados = [dados]

        firewall = {
            "dominio": "NÃO IDENTIFICADO",
            "privado": "NÃO IDENTIFICADO",
            "publico": "NÃO IDENTIFICADO"
        }

        for perfil in dados:

            nome = str(
                perfil.get("Name", "")
            ).lower()

            ativo = perfil.get("Enabled")

            if nome == "domain":

                firewall["dominio"] = (
                    "ATIVO" if ativo else "INATIVO"
                )

            elif nome == "private":

                firewall["privado"] = (
                    "ATIVO" if ativo else "INATIVO"
                )

            elif nome == "public":

                firewall["publico"] = (
                    "ATIVO" if ativo else "INATIVO"
                )

        return {
            "sucesso": True,
            "dominio": firewall["dominio"],
            "privado": firewall["privado"],
            "publico": firewall["publico"]
        }

    except json.JSONDecodeError:

        return {
            "sucesso": False,
            "mensagem": "Não foi possível interpretar a resposta do Firewall."
        }

    except Exception as e:

        return {
            "sucesso": False,
            "mensagem": f"Erro ao verificar Firewall: {e}"
        }


# ============================================================
# ANTIVÍRUS
# ============================================================

def verificar_antivirus():

    try:

        comando = (
            "Get-CimInstance "
            "-Namespace root/SecurityCenter2 "
            "-ClassName AntiVirusProduct | "
            "Select-Object displayName, productState | "
            "ConvertTo-Json -Compress"
        )

        resultado = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                comando
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore"
        )

        texto = resultado.stdout.strip()

        # Se o comando retornar vazio, tenta uma segunda forma
        # de consulta usando WMI.
        if not texto:

            comando_wmi = (
                "Get-WmiObject "
                "-Namespace root/SecurityCenter2 "
                "-Class AntiVirusProduct | "
                "Select-Object displayName, productState | "
                "ConvertTo-Json -Compress"
            )

            resultado = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    comando_wmi
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore"
            )

            texto = resultado.stdout.strip()

        if not texto:

            return {
                "sucesso": False,
                "mensagem": "Nenhum antivírus foi identificado."
            }

        dados = json.loads(texto)

        if isinstance(dados, dict):

            dados = [dados]

        antivirus = []

        for item in dados:

            nome = item.get(
                "displayName",
                "Nome não identificado"
            )

            estado = item.get(
                "productState",
                "Estado não identificado"
            )

            antivirus.append({
                "nome": nome,
                "estado": estado
            })

        return {
            "sucesso": True,
            "antivirus": antivirus
        }

    except json.JSONDecodeError:

        return {
            "sucesso": False,
            "mensagem": "Não foi possível interpretar as informações do antivírus."
        }

    except Exception as e:

        return {
            "sucesso": False,
            "mensagem": f"Erro ao verificar antivírus: {e}"
        }


# ============================================================
# DISCOS
# ============================================================

def formatar_gb(valor):

    return valor / (1024 ** 3)


def verificar_discos():

    discos = []

    for particao in psutil.disk_partitions():

        try:

            uso = psutil.disk_usage(
                particao.mountpoint
            )

            discos.append({
                "unidade": particao.mountpoint,
                "total_gb": round(
                    formatar_gb(uso.total), 2
                ),
                "usado_gb": round(
                    formatar_gb(uso.used), 2
                ),
                "livre_gb": round(
                    formatar_gb(uso.free), 2
                ),
                "uso_percentual": uso.percent
            })

        except Exception:

            continue

    return discos


# ============================================================
# MEMÓRIA RAM
# ============================================================

def verificar_memoria():

    memoria = psutil.virtual_memory()

    return {
        "total_gb": round(
            formatar_gb(memoria.total), 2
        ),
        "usado_gb": round(
            formatar_gb(memoria.used), 2
        ),
        "disponivel_gb": round(
            formatar_gb(memoria.available), 2
        ),
        "uso_percentual": memoria.percent
    }


# ============================================================
# PROCESSADOR
# ============================================================

def verificar_processador():

    try:

        comando = (
            "Get-CimInstance Win32_Processor | "
            "Select-Object Name, NumberOfCores, "
            "NumberOfLogicalProcessors | "
            "ConvertTo-Json -Compress"
        )

        resultado = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                comando
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore"
        )

        dados = json.loads(
            resultado.stdout
        )

        return {
            "modelo": dados.get(
                "Name",
                "Não identificado"
            ),
            "nucleos": dados.get(
                "NumberOfCores",
                "Não identificado"
            ),
            "threads": dados.get(
                "NumberOfLogicalProcessors",
                "Não identificado"
            ),
            "uso_percentual": psutil.cpu_percent(
                interval=1
            )
        }

    except Exception as e:

        return {
            "modelo": "Não identificado",
            "nucleos": "Não identificado",
            "threads": "Não identificado",
            "uso_percentual": psutil.cpu_percent(
                interval=1
            ),
            "erro": str(e)
        }


# ============================================================
# DNS
# ============================================================

def verificar_dns(host):

    try:

        resultado = socket.gethostbyname_ex(
            host
        )

        return {
            "sucesso": True,
            "host": host,
            "nome_canonico": resultado[0],
            "enderecos": resultado[2]
        }

    except Exception as e:

        return {
            "sucesso": False,
            "host": host,
            "mensagem": str(e)
        }


# ============================================================
# ROTAS
# ============================================================

def verificar_rotas():

    try:

        resultado = subprocess.run(
            [
                "route",
                "print"
            ],
            capture_output=True,
            text=True,
            encoding="cp850",
            errors="ignore"
        )

        if resultado.returncode == 0:

            return {
                "sucesso": True,
                "mensagem": "Tabela de rotas obtida com sucesso.",
                "rotas": resultado.stdout
            }

        return {
            "sucesso": False,
            "mensagem": "Não foi possível obter a tabela de rotas."
        }

    except Exception as e:

        return {
            "sucesso": False,
            "mensagem": str(e)
        }


# ============================================================
# RELATÓRIO JSON
# ============================================================

def gerar_relatorio_json(relatorio):

    pasta = os.path.join(
        os.path.dirname(
            os.path.abspath(__file__)
        ),
        "relatorios"
    )

    os.makedirs(
        pasta,
        exist_ok=True
    )

    data_hora = datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    arquivo = os.path.join(
        pasta,
        f"relatorio_diagnostico_{data_hora}.json"
    )

    with open(
        arquivo,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            relatorio,
            f,
            indent=4,
            ensure_ascii=False
        )

    return arquivo


# ============================================================
# RELATÓRIO HTML
# ============================================================

def gerar_relatorio_html(relatorio):

    pasta = os.path.join(
        os.path.dirname(
            os.path.abspath(__file__)
        ),
        "relatorios"
    )

    os.makedirs(
        pasta,
        exist_ok=True
    )

    data_hora = datetime.now().strftime(
        "%Y%m%d_%H%M%S"
    )

    arquivo = os.path.join(
        pasta,
        f"relatorio_diagnostico_{data_hora}.html"
    )

    html = f"""
<!DOCTYPE html>

<html lang="pt-BR">

<head>

<meta charset="UTF-8">

<title>Relatório de Diagnóstico</title>

<style>

body {{
    font-family: Arial, sans-serif;
    margin: 40px;
}}

h1 {{
    border-bottom: 2px solid #333;
    padding-bottom: 10px;
}}

h2 {{
    margin-top: 30px;
}}

table {{
    border-collapse: collapse;
    width: 100%;
}}

th, td {{
    border: 1px solid #ccc;
    padding: 8px;
    text-align: left;
}}

th {{
    background: #eee;
}}

pre {{
    background: #f5f5f5;
    padding: 15px;
    overflow: auto;
}}

</style>

</head>

<body>

<h1>Diagnóstico do Computador</h1>

<p>
<strong>Data:</strong>
{relatorio["data_hora"]}
</p>

<h2>Endereço testado</h2>

<p>
{relatorio["host_teste"]}
</p>

<h2>Firewall</h2>

<p>
Perfil Domínio:
{relatorio["firewall"].get("dominio")}
</p>

<p>
Perfil Privado:
{relatorio["firewall"].get("privado")}
</p>

<p>
Perfil Público:
{relatorio["firewall"].get("publico")}
</p>

<h2>Antivírus</h2>

<pre>
{json.dumps(
    relatorio["antivirus"],
    indent=4,
    ensure_ascii=False
)}
</pre>

<h2>Discos</h2>

<pre>
{json.dumps(
    relatorio["discos"],
    indent=4,
    ensure_ascii=False
)}
</pre>

<h2>Memória RAM</h2>

<pre>
{json.dumps(
    relatorio["memoria"],
    indent=4,
    ensure_ascii=False
)}
</pre>

<h2>Processador</h2>

<pre>
{json.dumps(
    relatorio["processador"],
    indent=4,
    ensure_ascii=False
)}
</pre>

<h2>DNS</h2>

<pre>
{json.dumps(
    relatorio["dns"],
    indent=4,
    ensure_ascii=False
)}
</pre>

<h2>Rotas</h2>

<pre>
{relatorio["rotas"].get("rotas", "")}
</pre>

<h2>Teste de portas</h2>

<pre>
{json.dumps(
    relatorio["portas"],
    indent=4,
    ensure_ascii=False
)}
</pre>

</body>

</html>
"""

    with open(
        arquivo,
        "w",
        encoding="utf-8"
    ) as f:

        f.write(html)

    return arquivo


# ============================================================
# PROGRAMA PRINCIPAL
# ============================================================

def main():

    print()
    print("=" * 60)
    print("             DIAGNÓSTICO DO COMPUTADOR")
    print("=" * 60)

    relatorio = {
        "data_hora": datetime.now().strftime(
            "%d/%m/%Y %H:%M:%S"
        )
    }

    # --------------------------------------------------------
    # ENDEREÇO
    # --------------------------------------------------------

    print()
    print("[1] ENDEREÇO PARA TESTE DE REDE")
    print("-" * 60)

    host = input(
        "Digite o site ou endereço IP que deseja testar: "
    ).strip()

    while not host:

        print()

        print(
            "É necessário informar um site ou endereço IP."
        )

        host = input(
            "Digite o site ou endereço IP que deseja testar: "
        ).strip()

    relatorio["host_teste"] = host

    print()
    print(
        f"Endereço selecionado: {host}"
    )

    # --------------------------------------------------------
    # FIREWALL
    # --------------------------------------------------------

    print()
    print("[2] FIREWALL")
    print("-" * 60)

    firewall = verificar_firewall()

    if firewall["sucesso"]:

        print(
            f"Perfil Domínio: {firewall['dominio']}"
        )

        print(
            f"Perfil Privado: {firewall['privado']}"
        )

        print(
            f"Perfil Público: {firewall['publico']}"
        )

    else:

        print(
            firewall["mensagem"]
        )

    relatorio["firewall"] = firewall

    # --------------------------------------------------------
    # ANTIVÍRUS
    # --------------------------------------------------------

    print()
    print("[3] ANTIVÍRUS")
    print("-" * 60)

    antivirus = verificar_antivirus()

    if antivirus["sucesso"]:

        for item in antivirus["antivirus"]:

            print(
                f"Antivírus encontrado: {item['nome']}"
            )

            print(
                f"Estado: {item['estado']}"
            )

    else:

        print(
            antivirus["mensagem"]
        )

    relatorio["antivirus"] = antivirus

    # --------------------------------------------------------
    # DISCOS
    # --------------------------------------------------------

    print()
    print("[4] DISCOS")
    print("-" * 60)

    discos = verificar_discos()

    for disco in discos:

        print(
            f"Unidade: {disco['unidade']}"
        )

        print(
            f"Total: {disco['total_gb']:.2f} GB"
        )

        print(
            f"Usado: {disco['usado_gb']:.2f} GB"
        )

        print(
            f"Livre: {disco['livre_gb']:.2f} GB"
        )

        print(
            f"Uso: {disco['uso_percentual']}%"
        )

        print()

    relatorio["discos"] = discos

    # --------------------------------------------------------
    # MEMÓRIA
    # --------------------------------------------------------

    print()
    print("[5] MEMÓRIA RAM")
    print("-" * 60)

    memoria = verificar_memoria()

    print(
        f"Total: {memoria['total_gb']:.2f} GB"
    )

    print(
        f"Usado: {memoria['usado_gb']:.2f} GB"
    )

    print(
        f"Disponível: {memoria['disponivel_gb']:.2f} GB"
    )

    print(
        f"Uso: {memoria['uso_percentual']}%"
    )

    relatorio["memoria"] = memoria

    # --------------------------------------------------------
    # PROCESSADOR
    # --------------------------------------------------------

    print()
    print("[6] PROCESSADOR")
    print("-" * 60)

    processador = verificar_processador()

    print(
        f"Modelo: {processador['modelo']}"
    )

    print(
        f"Núcleos: {processador['nucleos']}"
    )

    print(
        f"Threads: {processador['threads']}"
    )

    print(
        f"Uso atual: {processador['uso_percentual']}%"
    )

    relatorio["processador"] = processador

    # --------------------------------------------------------
    # DNS
    # --------------------------------------------------------

    print()
    print("[7] RESOLUÇÃO DNS")
    print("-" * 60)

    print(
        f"Testando: {host}"
    )

    dns = verificar_dns(host)

    if dns["sucesso"]:

        print("Status: OK")

        print(
            "Endereço(s): "
            + ", ".join(dns["enderecos"])
        )

    else:

        print("Status: ERRO")

        print(
            f"Mensagem: {dns['mensagem']}"
        )

    relatorio["dns"] = dns

    # --------------------------------------------------------
    # ROTAS
    # --------------------------------------------------------

    print()
    print("[8] TABELA DE ROTAS")
    print("-" * 60)

    rotas = verificar_rotas()

    print(
        rotas["mensagem"]
    )

    relatorio["rotas"] = rotas

    # --------------------------------------------------------
    # PORTAS
    # --------------------------------------------------------

    print()
    print("[9] TESTE OPCIONAL DE PORTAS")
    print("-" * 60)

    print(
        "As portas 22 (SSH) e 443 (HTTPS)"
    )

    print(
        f"serão testadas no endereço: {host}"
    )

    print()

    opcao = input(
        "Deseja testar as portas 22 e 443? (S/N): "
    ).strip().lower()

    portas = {}

    if opcao == "s":

        print()

        print(
            f"Testando portas em: {host}"
        )

        print("-" * 60)

        for porta in [22, 443]:

            resultado = testar_conexao_porta(
                host,
                porta
            )

            portas[str(porta)] = resultado

            print(
                f"Porta {porta}: "
                f"{resultado['status']}"
            )

            print(
                f"  {resultado['mensagem']}"
            )

    elif opcao == "n":

        print()
        print(
            "Teste de portas não realizado."
        )

    else:

        print()
        print(
            "Opção inválida. Teste de portas não realizado."
        )

    relatorio["portas"] = portas

    # --------------------------------------------------------
    # RELATÓRIOS
    # --------------------------------------------------------

    print()
    print("=" * 60)
    print("GERAÇÃO DOS RELATÓRIOS")
    print("=" * 60)

    arquivo_json = gerar_relatorio_json(
        relatorio
    )

    arquivo_html = gerar_relatorio_html(
        relatorio
    )

    print()
    print("Relatório JSON criado:")

    print(
        arquivo_json
    )

    print()
    print("Relatório HTML criado:")

    print(
        arquivo_html
    )

    # --------------------------------------------------------
    # FINAL
    # --------------------------------------------------------

    print()
    print("=" * 60)
    print("DIAGNÓSTICO CONCLUÍDO")
    print("=" * 60)

    input(
        "\nPressione ENTER para fechar..."
    )


# ============================================================
# INÍCIO DO PROGRAMA
# ============================================================

if __name__ == "__main__":

    main()