cd users-services

# Crear entorno virtual
python -m venv venv
source venv/bin/activate  # macOS/Linux

# Instalar dependencias
pip install -r requirements.txt

# Ejecutar tests (valida hipótesis sin servidor)
pytest tests/ -v --cov=. --cov-report=term-missing

# Ejecutar test específico de hipótesis AH008
pytest tests/test_chain_integration.py::TestCadenaCompleta::test_hipotesis_ah008_100_por_ciento -v

# Levantar servidor
uvicorn main:app --reload

# En otra terminal: Simulación de escenarios de ataque
python jmeter/simulate_load.py