import os

# ==============================================================================
# Internal Folder Code Packer
# ==============================================================================

# مسیر هدف را دقیقاً روی پوشه internal تنظیم کردیم
TARGET_DIR = './internal'
OUTPUT_FILE = 'internal_source_code.txt'

# برای جلوگیری از شلوغی، فقط فایل‌های سورس گو (Go) را استخراج می‌کنیم
ALLOWED_EXTENSIONS = {'.go'}

def gather_internal_code():
    if not os.path.exists(TARGET_DIR):
        print(f"[!] Error: Directory '{TARGET_DIR}' not found!")
        return 0

    total_files = 0
    with open(OUTPUT_FILE, 'w', encoding='utf-8') as out_file:
        for root, dirs, files in os.walk(TARGET_DIR):
            for file in files:
                ext = os.path.splitext(file)[1].lower()
                
                if ext in ALLOWED_EXTENSIONS:
                    file_path = os.path.join(root, file)
                    
                    # نوشتن هدر تمیز برای هر فایل
                    out_file.write("=" * 80 + "\n")
                    out_file.write(f"File Path: {file_path}\n")
                    out_file.write("=" * 80 + "\n\n")
                    
                    try:
                        with open(file_path, 'r', encoding='utf-8') as f:
                            out_file.write(f.read())
                        total_files += 1
                    except Exception as e:
                        out_file.write(f"// [Error reading file: {e}]\n")
                    
                    out_file.write("\n\n\n")
    
    return total_files

if __name__ == '__main__':
    print(f"[*] Scanning directory: {os.path.abspath(TARGET_DIR)}")
    extracted_count = gather_internal_code()
    if extracted_count > 0:
        print(f"[+] Successfully packed {extracted_count} '.go' files into '{OUTPUT_FILE}'")
    else:
        print("[-] No '.go' files found or directory is empty.")