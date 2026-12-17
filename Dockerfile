# Recipe for running SENTINEL in a container (used by Hugging Face Spaces).
# 1. start from a small Linux image with Python 3.13
# 2. install the libraries
# 3. copy the project and train the AI models (so startup is fast)
# 4. start the server in cloud mode on port 7860 (the port Spaces expects)
FROM python:3.13-slim

# Hugging Face runs containers as user id 1000; create it and work in its home.
RUN useradd -m -u 1000 user
USER user
ENV HOME=/home/user \
    PATH=/home/user/.local/bin:$PATH \
    PYTHONUNBUFFERED=1
WORKDIR $HOME/app

COPY --chown=user requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

COPY --chown=user . .
RUN python -m ai_detection.train

EXPOSE 7860
CMD ["python", "run.py", "--cloud", "--port", "7860"]
