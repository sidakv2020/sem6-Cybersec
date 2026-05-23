import subprocess, shlex, os
from flask import Flask, render_template, request

app = Flask(__name__)

@app.route('/', methods=['GET', 'POST'])
def index():
    output = None
    image = ''
    threshold = 'CRITICAL'
    if request.method == 'POST':
        image = request.form.get('image', '').strip()
        threshold = request.form.get('threshold', 'CRITICAL').strip()
        if not image:
            output = 'Error: Docker image is required.'
        else:
            cmd = f"./scanner.py {shlex.quote(image)} --threshold {shlex.quote(threshold)}"
            # Run the scanner in the project root directory
            proc = subprocess.Popen(
                cmd,
                shell=True,
                cwd=os.path.abspath(os.path.join(os.path.dirname(__file__), '..')),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            stdout, _ = proc.communicate()
            output = stdout
    return render_template('index.html', output=output, image=image, threshold=threshold)

if __name__ == '__main__':
    # Listen on all interfaces for easy access
    port = int(os.getenv('PORT', '5000'))
    app.run(host='0.0.0.0', port=port, debug=False)
