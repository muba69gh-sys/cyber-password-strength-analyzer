@echo off
REM Ensure script runs from its own directory, use venv python if available
pushd %~dp0 || exit /b 1

REM If a virtual environment python exists, use it to run Streamlit so activation isn't required
if exist "venv\Scripts\python.exe" (
	"venv\Scripts\python.exe" -m streamlit run "app.py" %*
) else (
	REM Fall back to system python (assumes streamlit is installed globally)
	python -m streamlit run "app.py" %*
)

popd
