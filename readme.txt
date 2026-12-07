How to run the application

Step 1:
Go to the official nmap website and download the windows version of nmap and install it on your device "https://nmap.org/download"

Step 2:
Move all files to same folder, e.g. "C:\Users\Personal\Documents\Python"

Step 3:
In your cmd move to the directory where the files were moved to 
e.g. "cd C:\Users\Personal\Documents\Python" then run these commands (run each line by itself):
If running into the issue of activating the script use:  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
Py -m venv venv
Venv\Scripts\activate
py -m pip install --upgrade pip
py -m pip install python-nmap python-dotenv google-genai openai customtkinter

Step 4:
Open all files in python and run the module called Updated_GUI.py

Using AI-Assisted Nmap Scanner:

1. You will be prompted to input a target such as scanme.nmap.org, a set number of ports 1-100, and then nmap arguments such as -sV .

2. You then click scan which will then start the scan on the target.

3. Once the scan is completed it will prompt you to save the raw xml file somewhere on your device. 

4. Then if the AI APIs are not congested from other traffic a AI-generated report will appear in the "AI-Generated Report" Tab.

5. There is also a help tab which provides various nmap arguments that can be used
