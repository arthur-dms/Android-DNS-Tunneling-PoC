import math
import struct
import subprocess
import os

# CONFIGURATION (Windows Hint)
ANDROID_JAR_PATH = r"C:\Users\<USER>\AppData\Local\Android\Sdk\platforms\<VERSION>\android.jar"
ANDROID_D8_PATH = r"C:\Users\<USER>\AppData\Local\Android\Sdk\build-tools\<VERSION>\d8.bat"

FILE = "MaliciousPayload"

def create_files_jar(file_name = FILE):

    java_file = file_name + ".java"
    class_file = file_name + ".class"
    jar_file = file_name + ".jar"

    # .class
    print(f"Compiling {java_file} ...")
    compiled_class = subprocess.run(["javac", "-classpath", ANDROID_JAR_PATH, "--release", "8", java_file], capture_output=True, text=True, check=True)
    if compiled_class.returncode != 0:
        print(f"Error compiling {java_file}")
        if os.path.exists(class_file) :
            os.remove(class_file)
        return
    print(f"{class_file} generated successfully")

    # .jar
    print(f"Converting {class_file} to {jar_file}")
    compiled_dex = subprocess.run([ANDROID_D8_PATH, class_file, "--output", jar_file], capture_output=True, text=True, check=True)
    if compiled_dex.returncode != 0:
        print(f"Error compiling {class_file}")
        if os.path.exists(jar_file) :
            os.remove(jar_file)
        return
    print(f"{jar_file} generated successfully")

    return

def create_files_dex(file_name = FILE):

    java_file = file_name + ".java"
    class_file = file_name + ".class"
    dex_file = "classes.dex"

    # .class
    print(f"Compiling {java_file} ...")
    compiled_class = subprocess.run(["javac", "-classpath", ANDROID_JAR_PATH, "--release", "8", java_file], capture_output=True, text=True, check=True)
    if compiled_class.returncode != 0:
        print(f"Error compiling {java_file}")
        if os.path.exists(class_file) :
            os.remove(class_file)
        return
    print(f"{class_file} generated successfully")

    # .dex
    print(f"Converting {class_file} to {dex_file}")
    compiled_dex = subprocess.run([ANDROID_D8_PATH, "--lib", ANDROID_JAR_PATH, class_file], capture_output=True, text=True, check=True)
    if compiled_dex.returncode != 0:
        print(f"Error compiling {class_file}")
        if os.path.exists(dex_file) :
            os.remove(dex_file)
        return
    print(f"{dex_file} generated successfully")

    return

def delete_files(file_name = FILE):
    if os.path.exists(f"{file_name}.class"):
        print(f"Deleting {file_name}.class  ...")
        os.remove(f"{file_name}.class")
    if os.path.exists(f"{file_name}.jar"):
        print(f"Deleting {file_name}.jar  ...")
        os.remove(f"{file_name}.jar")
    #if os.path.exists("classes.dex"):
    #    print(f"Deleting classes.dex  ...")
    #    os.remove("classes.dex")

def create_byte_chunks(file_bytes, max_chunk_size = 45):
    header_size = 4
    payload_size = max_chunk_size - header_size

    total_bytes = len(file_bytes)
    total_chunks = math.ceil(total_bytes / payload_size)

    chunks = []
    for sequence_id in range(total_chunks):
        start = sequence_id * payload_size
        end = start + payload_size

        header = struct.pack("!I", sequence_id)
        body = file_bytes[start:end]

        chunk = header + body
        chunks.append(chunk)

    return chunks

if __name__ == "__main__":
    create_files_dex(FILE)

    dex_bytes = open("classes.dex", "rb").read()
    chunk_repository = create_byte_chunks(dex_bytes, 45)

    print(f"{len(chunk_repository)} chunks created.")

    #delete_files(FILE)