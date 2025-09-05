import os
import json
import time
from flask import render_template, request, jsonify, flash, redirect, url_for, send_file, session
from werkzeug.utils import secure_filename
from app import app
from steganography import SteganoTool
from encryption import EncryptionTool
from image_processor import ImageProcessor
import uuid

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'bmp'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route('/')
def index():
    return render_template('index.html')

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
        input_filename = secure_filename(input_file.filename)
        input_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{session_id}_input_{input_filename}")
        input_file.save(input_path)
        
        # Save cover file if provided
        cover_path = None
        if cover_file and cover_file.filename != '' and allowed_file(cover_file.filename):
            cover_filename = secure_filename(cover_file.filename)
            cover_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{session_id}_cover_{cover_filename}")
            cover_file.save(cover_path)
        
        # Initialize tools
        steg_tool = SteganoTool()
        encrypt_tool = EncryptionTool()
        
        # Analyze uploaded image
        analysis = steg_tool.analyze_image(input_path)
        
        return jsonify({
            'success': True,
            'session_id': session_id,
            'analysis': analysis,
            'input_file': input_filename,
            'cover_file': cover_file.filename if cover_file else None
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
            if file and allowed_file(file.filename):
                filename = secure_filename(file.filename)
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
