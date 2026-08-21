import gradio as gr
import uvicorn

from main import app as fastapi_app

with gr.Blocks() as demo:
    gr.Markdown("## Output Sanitize Gate\nPOST `/sanitize-output` with `{channel, output}`.")

app = gr.mount_gradio_app(fastapi_app, demo, path="/ui")

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=7860)
