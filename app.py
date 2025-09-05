import os
import json
import time
import logging
from flask import Flask, render_template, request, jsonify, flash, redirect, url_for, send_file, session
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix
from steganography import SteganoTool
from encryption import EncryptionTool
from image_processor import ImageProcessor
import uuid

# Configure logging
logging.basicConfig(level=logging.DEBUG)

# Create the app
app = Flask(__name__)
app.secret_key = os.environ.get("SESSION_SECRET", "cybercloak_secret_key_2024")
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# Configuration
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size
app.config['UPLOAD_FOLDER'] = 'uploads'

# Ensure upload folder exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'bmp'}

def allowed_file(filename):
    return filename and '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route('/')
def index():
    return send_file('index.html')

@app.route('/extract_decrypt', methods=['POST'])
def extract_decrypt():
    try:
        # Get uploaded file
        if 'encrypted_image' not in request.files:
            return jsonify({'error': 'No encrypted image provided'}), 400
        
        encrypted_file = request.files['encrypted_image']
        if encrypted_file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        # Save uploaded file
        session_id = str(uuid.uuid4())
        filename = secure_filename(encrypted_file.filename or 'encrypted.png')
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{session_id}_encrypted_{filename}")
        encrypted_file.save(file_path)
        
        # Initialize tools
        steg_tool = SteganoTool()
        encrypt_tool = EncryptionTool()
        
        # Extract message from image
        extracted_message = steg_tool.extract_message(file_path)
        
        if not extracted_message:
            return jsonify({'error': 'No hidden message found in image'}), 400
        
        # Try to decrypt if password provided
        password = request.form.get('decrypt_password', '')
        if password:
            try:
                decrypted_message = encrypt_tool.decrypt_data(extracted_message, password)
                final_message = decrypted_message
            except Exception as e:
                # If decryption fails, maybe it wasn't encrypted
                final_message = extracted_message
        else:
            final_message = extracted_message
        
        # Clean up uploaded file
        try:
            os.remove(file_path)
        except:
            pass
        
        return jsonify({
            'success': True,
            'message': final_message,
            'was_encrypted': bool(password and final_message != extracted_message)
        })
        
    except Exception as e:
        app.logger.error(f"Extract/decrypt error: {str(e)}")
        return jsonify({'error': f'Extraction failed: {str(e)}'}), 500

@app.route('/upload', methods=['POST'])
def upload_file():
    try:
        if 'input_image' not in request.files:
            return jsonify({'error': 'No input image provided'}), 400
        
        input_file = request.files['input_image']
        cover_file = request.files.get('cover_image')
        
        if input_file.filename == '':
            return jsonify({'error': 'No input image selected'}), 400
        
        if not allowed_file(input_file.filename):
            return jsonify({'error': 'Invalid file type'}), 400
        
        # Generate unique session ID for this upload
        session_id = str(uuid.uuid4())
        session['current_session'] = session_id
        
        # Save input file
        input_filename = secure_filename(input_file.filename or 'input.jpg')
        input_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{session_id}_input_{input_filename}")
        input_file.save(input_path)
        
        # Save cover file if provided
        cover_path = None
        if cover_file and cover_file.filename and cover_file.filename != '' and allowed_file(cover_file.filename):
            cover_filename = secure_filename(cover_file.filename or 'cover.jpg')
            cover_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{session_id}_cover_{cover_filename}")
            cover_file.save(cover_path)
        
        # Initialize tools
        steg_tool = SteganoTool()
        
        # Analyze uploaded image
        analysis = steg_tool.analyze_image(input_path)
        
        return jsonify({
            'success': True,
            'session_id': session_id,
            'analysis': analysis,
            'input_file': input_filename,
            'cover_file': cover_file.filename if cover_file and cover_file.filename else None
        })
        
    except Exception as e:
        app.logger.error(f"Upload error: {str(e)}")
        return jsonify({'error': f'Upload failed: {str(e)}'}), 500

@app.route('/encrypt_hide', methods=['POST'])
def encrypt_hide():
    try:
        session_id = request.form.get('session_id')
        message = request.form.get('message', '')
        password = request.form.get('password', '')
        
        if not session_id:
            return jsonify({'error': 'No active session'}), 400
        
        # Find input file
        input_files = [f for f in os.listdir(app.config['UPLOAD_FOLDER']) 
                      if f.startswith(f"{session_id}_input_")]
        
        if not input_files:
            return jsonify({'error': 'Input file not found'}), 400
        
        input_path = os.path.join(app.config['UPLOAD_FOLDER'], input_files[0])
        
        # Initialize tools
        steg_tool = SteganoTool()
        encrypt_tool = EncryptionTool()
        
        # Encrypt message if password provided
        if password:
            encrypted_message = encrypt_tool.encrypt_data(message, password)
        else:
            encrypted_message = message
        
        # Hide message in image
        output_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{session_id}_output.png")
        success = steg_tool.hide_message(input_path, encrypted_message, output_path)
        
        if success:
            # Perform security analysis
            security_analysis = steg_tool.security_analysis(output_path)
            
            return jsonify({
                'success': True,
                'output_file': f"{session_id}_output.png",
                'security_analysis': security_analysis
            })
        else:
            return jsonify({'error': 'Failed to hide message in image'}), 500
            
    except Exception as e:
        app.logger.error(f"Encrypt/Hide error: {str(e)}")
        return jsonify({'error': f'Process failed: {str(e)}'}), 500

@app.route('/decrypt_reveal', methods=['POST'])
def decrypt_reveal():
    try:
        session_id = request.form.get('session_id')
        password = request.form.get('password', '')
        
        if not session_id:
            return jsonify({'error': 'No active session'}), 400
        
        # Find input file
        input_files = [f for f in os.listdir(app.config['UPLOAD_FOLDER']) 
                      if f.startswith(f"{session_id}_input_")]
        
        if not input_files:
            return jsonify({'error': 'Input file not found'}), 400
        
        input_path = os.path.join(app.config['UPLOAD_FOLDER'], input_files[0])
        
        # Initialize tools
        steg_tool = SteganoTool()
        encrypt_tool = EncryptionTool()
        
        # Extract hidden message
        hidden_message = steg_tool.extract_message(input_path)
        
        if hidden_message:
            # Try to decrypt if password provided
            if password:
                try:
                    decrypted_message = encrypt_tool.decrypt_data(hidden_message, password)
                    revealed_message = decrypted_message
                except:
                    revealed_message = "Failed to decrypt with provided password"
            else:
                revealed_message = hidden_message
            
            return jsonify({
                'success': True,
                'message': revealed_message,
                'encrypted': bool(password)
            })
        else:
            return jsonify({'error': 'No hidden message found in image'}), 404
            
    except Exception as e:
        app.logger.error(f"Decrypt/Reveal error: {str(e)}")
        return jsonify({'error': f'Process failed: {str(e)}'}), 500

@app.route('/format_convert', methods=['POST'])
def format_convert():
    try:
        session_id = request.form.get('session_id')
        target_format = request.form.get('target_format', 'PNG').upper()
        quality = int(request.form.get('quality', 85))
        
        if not session_id:
            return jsonify({'error': 'No active session'}), 400
        
        # Find input file
        input_files = [f for f in os.listdir(app.config['UPLOAD_FOLDER']) 
                      if f.startswith(f"{session_id}_input_")]
        
        if not input_files:
            return jsonify({'error': 'Input file not found'}), 400
        
        input_path = os.path.join(app.config['UPLOAD_FOLDER'], input_files[0])
        
        # Initialize image processor
        processor = ImageProcessor()
        
        # Convert format
        output_path = os.path.join(app.config['UPLOAD_FOLDER'], 
                                 f"{session_id}_converted.{target_format.lower()}")
        
        success, file_size = processor.convert_format(input_path, output_path, target_format, quality)
        
        if success:
            original_size = os.path.getsize(input_path)
            space_saved = max(0, (original_size - file_size) / original_size * 100)
            
            return jsonify({
                'success': True,
                'output_file': f"{session_id}_converted.{target_format.lower()}",
                'original_size': original_size,
                'new_size': file_size,
                'space_saved': round(space_saved, 1)
            })
        else:
            return jsonify({'error': 'Format conversion failed'}), 500
            
    except Exception as e:
        app.logger.error(f"Format conversion error: {str(e)}")
        return jsonify({'error': f'Conversion failed: {str(e)}'}), 500

@app.route('/download/<filename>')
def download_file(filename):
    try:
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        if os.path.exists(file_path):
            return send_file(file_path, as_attachment=True)
        else:
            return "File not found", 404
    except Exception as e:
        app.logger.error(f"Download error: {str(e)}")
        return "Download failed", 500

@app.route('/batch_process', methods=['POST'])
def batch_process():
    try:
        files = request.files.getlist('files')
        operation = request.form.get('operation', 'analyze')
        
        if not files:
            return jsonify({'error': 'No files provided'}), 400
        
        session_id = str(uuid.uuid4())
        results = []
        
        steg_tool = SteganoTool()
        processor = ImageProcessor()
        
        for i, file in enumerate(files):
            if file and allowed_file(file.filename or ''):
                filename = secure_filename(file.filename or f'file_{i}.jpg')
                file_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{session_id}_batch_{i}_{filename}")
                file.save(file_path)
                
                if operation == 'analyze':
                    analysis = steg_tool.analyze_image(file_path)
                    results.append({
                        'filename': filename,
                        'analysis': analysis,
                        'status': 'completed'
                    })
                elif operation == 'convert':
                    target_format = request.form.get('batch_format', 'PNG')
                    output_path = os.path.join(app.config['UPLOAD_FOLDER'], 
                                             f"{session_id}_batch_converted_{i}.{target_format.lower()}")
                    success, file_size = processor.convert_format(file_path, output_path, target_format)
                    results.append({
                        'filename': filename,
                        'success': success,
                        'output_file': f"{session_id}_batch_converted_{i}.{target_format.lower()}" if success else None,
                        'status': 'completed' if success else 'failed'
                    })
        
        return jsonify({
            'success': True,
            'session_id': session_id,
            'results': results
        })
        
    except Exception as e:
        app.logger.error(f"Batch process error: {str(e)}")
        return jsonify({'error': f'Batch processing failed: {str(e)}'}), 500

@app.route('/get_progress/<session_id>')
def get_progress(session_id):
    # Simulate progress for demo purposes
    # In a real implementation, you'd track actual processing progress
    progress = min(100, int(time.time() * 10) % 100)
    return jsonify({'progress': progress})

@app.route('/apply_filter', methods=['POST'])
def apply_filter():
    try:
        session_id = request.form.get('session_id')
        filter_type = request.form.get('filter_type', 'blur')

        if not session_id:
            return jsonify({'error': 'No active session'}), 400

        # Find input file
        input_files = [f for f in os.listdir(app.config['UPLOAD_FOLDER'])
                      if f.startswith(f"{session_id}_input_")]

        if not input_files:
            return jsonify({'error': 'Input file not found'}), 400

        input_path = os.path.join(app.config['UPLOAD_FOLDER'], input_files[0])

        # Initialize processor
        processor = ImageProcessor()

        # Apply filter
        output_path = os.path.join(app.config['UPLOAD_FOLDER'],
                                  f"{session_id}_filtered_{filter_type}.png")

        success = processor.apply_filter(input_path, output_path, filter_type)

        if success:
            return jsonify({
                'success': True,
                'output_file': f"{session_id}_filtered_{filter_type}.png",
                'filter_type': filter_type
            })
        else:
            return jsonify({'error': 'Filter application failed'}), 500

    except Exception as e:
        app.logger.error(f"Filter error: {str(e)}")
        return jsonify({'error': f'Filter failed: {str(e)}'}), 500

@app.route('/add_watermark', methods=['POST'])
def add_watermark():
    try:
        session_id = request.form.get('session_id')
        watermark_text = request.form.get('watermark_text', 'CyberCloak')
        position = request.form.get('position', 'bottom-right')
        opacity = float(request.form.get('opacity', 0.5))

        if not session_id:
            return jsonify({'error': 'No active session'}), 400

        # Find input file
        input_files = [f for f in os.listdir(app.config['UPLOAD_FOLDER'])
                      if f.startswith(f"{session_id}_input_")]

        if not input_files:
            return jsonify({'error': 'Input file not found'}), 400

        input_path = os.path.join(app.config['UPLOAD_FOLDER'], input_files[0])

        # Initialize processor
        processor = ImageProcessor()

        # Add watermark
        output_path = os.path.join(app.config['UPLOAD_FOLDER'],
                                  f"{session_id}_watermarked.png")

        success = processor.add_watermark(input_path, output_path, watermark_text, position, opacity)

        if success:
            return jsonify({
                'success': True,
                'output_file': f"{session_id}_watermarked.png",
                'watermark_text': watermark_text
            })
        else:
            return jsonify({'error': 'Watermark addition failed'}), 500

    except Exception as e:
        app.logger.error(f"Watermark error: {str(e)}")
        return jsonify({'error': f'Watermark failed: {str(e)}'}), 500

@app.route('/extract_metadata', methods=['POST'])
def extract_metadata():
    try:
        session_id = request.form.get('session_id')

        if not session_id:
            return jsonify({'error': 'No active session'}), 400

        # Find input file
        input_files = [f for f in os.listdir(app.config['UPLOAD_FOLDER'])
                      if f.startswith(f"{session_id}_input_")]

        if not input_files:
            return jsonify({'error': 'Input file not found'}), 400

        input_path = os.path.join(app.config['UPLOAD_FOLDER'], input_files[0])

        # Initialize processor
        processor = ImageProcessor()

        # Extract metadata
        metadata = processor.extract_metadata(input_path)

        return jsonify({
            'success': True,
            'metadata': metadata
        })

    except Exception as e:
        app.logger.error(f"Metadata extraction error: {str(e)}")
        return jsonify({'error': f'Metadata extraction failed: {str(e)}'}), 500

@app.route('/compress_image', methods=['POST'])
def compress_image():
    try:
        session_id = request.form.get('session_id')
        quality = int(request.form.get('quality', 80))

        if not session_id:
            return jsonify({'error': 'No active session'}), 400

        # Find input file
        input_files = [f for f in os.listdir(app.config['UPLOAD_FOLDER'])
                      if f.startswith(f"{session_id}_input_")]

        if not input_files:
            return jsonify({'error': 'Input file not found'}), 400

        input_path = os.path.join(app.config['UPLOAD_FOLDER'], input_files[0])

        # Initialize processor
        processor = ImageProcessor()

        # Compress image
        output_path = os.path.join(app.config['UPLOAD_FOLDER'],
                                  f"{session_id}_compressed.jpg")

        success, new_size = processor.compress_image(input_path, output_path, quality)

        if success:
            original_size = os.path.getsize(input_path)
            compression_ratio = ((original_size - new_size) / original_size) * 100

            return jsonify({
                'success': True,
                'output_file': f"{session_id}_compressed.jpg",
                'original_size': original_size,
                'new_size': new_size,
                'compression_ratio': round(compression_ratio, 1),
                'quality': quality
            })
        else:
            return jsonify({'error': 'Compression failed'}), 500

    except Exception as e:
        app.logger.error(f"Compression error: {str(e)}")
        return jsonify({'error': f'Compression failed: {str(e)}'}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
