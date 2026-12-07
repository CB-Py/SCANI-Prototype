import io
import re
from pathlib import Path
import customtkinter as ctk
import nmaptesting
from tkinter import filedialog, messagebox
from new_ai_analyzer import parse_xml, ai_analyzer

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

#Main GUI class
class App(ctk.CTk):
    #initialise application and components
    def __init__(self):
        super().__init__()

        #Main application window
        self.title("AI-Assisted Nmap Scanner")
        self.geometry("850x700")

        #Store scan data and report
        self.scan_data = []
        self.ai_report = ""

        #Main display and heading
        ctk.CTkLabel(
            self, text="AI-Assisted Nmap Scanner",
            font=("Arial", 24, "bold")
        ).pack(pady=12)

        #Creates input field for IP address
        self.target = ctk.CTkEntry(
            self, placeholder_text="Target IP or hostname", width=450
        )
        self.target.pack(pady=5)

        #input field for specific ports and ranges
        self.ports = ctk.CTkEntry(
            self, placeholder_text="Enter Ports (e.g. 1-500 or 22,80,443)", width=450
        )
        self.ports.pack(pady=5)
        #input field for additional arguments
        self.arguments = ctk.CTkEntry(
            self, placeholder_text="Nmap arguments (default: -sV)", width=450
        )
        self.arguments.pack(pady=5)

        #Creates button that calls start_scan()
        self.scan_button = ctk.CTkButton(
            self, text="Start Scan", command=self.start_scan
        )
        self.scan_button.pack(pady=12)

        #Creates tabs section
        self.tabs = ctk.CTkTabview(self)
        self.tabs.pack(fill="both", expand=True, padx=15, pady=10)

        #Adds tabs for scan results, ai report, and help
        self.tabs.add("Scan Results")
        self.tabs.add("AI Generated Report")
        self.tabs.add("Help")

        #Creates scrollable textbox for nmap scan results
        self.scan_output = ctk.CTkTextbox(
            self.tabs.tab("Scan Results"), wrap="word"
        )
        self.scan_output.pack(fill="both", expand=True, padx=8, pady=8)

        #Creates scrollable text box for report
        self.ai_output = ctk.CTkTextbox(
            self.tabs.tab("AI Generated Report"), wrap="word"
        )
        self.ai_output.pack(fill="both", expand=True, padx=8, pady=8)

        #Creates scrollable help textbox
        self.help_output = ctk.CTkTextbox(
        self.tabs.tab("Help"),
                    font = ("Consolas", 13),
                    wrap = "word"
                )

        #Positions help textbox within its tab
        self.help_output.pack(
                    fill = "both",
                    expand = True,
                    padx = 10,
                    pady = 10
                )

        #nmap command references
        self.help_output.insert("1.0", self.get_nmap_help())
        #Makes help textbox Read Only
        self.help_output.configure(state = "disabled")
  
    def get_nmap_help(self):
            return """
        NMAP COMMAND REFERENCE
        ======================
    
        BASIC USAGE
        -----------
        nmap <target>
            Scan the most common 1,000 TCP ports on a target.
    
        nmap 192.168.1.10
            Example: Scan a specific IP address.
    
        nmap 192.168.1.0/24
            Scan a network range (CIDR notation).
    
        nmap -iL targets.txt
            Read targets from a text file.
    
    
        HOST DISCOVERY
        --------------
        -sn
            Discover live hosts without performing a port scan.
    
        -sL
            List targets without scanning them.
    
        -Pn
            Skip host discovery and treat targets as online.
    
        -PS
            TCP SYN host discovery.
    
        -PA
            TCP ACK host discovery.
    
        -PU
            UDP host discovery.
    
        -PE
            ICMP echo discovery.
    
    
        PORT SCANNING
        -------------
        -sT
            TCP connect scan.
    
        -sS
            TCP SYN scan. Usually requires elevated privileges.
    
        -sU
            UDP port scan.
    
        -sA
            TCP ACK scan, primarily for firewall-rule analysis.
    
        -sW
            TCP window scan.
    
        -sM
            TCP Maimon scan.
    
        -sN
            TCP NULL scan.
    
        -sF
            TCP FIN scan.
    
        -sX
            TCP Xmas scan.
    
    
        PORT SELECTION
        --------------
        -p 80
            Scan port 80.
    
        -p 1-1000
            Scan ports 1 through 1000.
    
        -p 22,80,443
            Scan specific ports.
    
        -p-
            Scan all TCP ports (1-65535).
    
        --top-ports 100
            Scan the 100 most common ports.
    
        -F
            Fast scan using fewer ports.
    
        -r
            Scan ports sequentially instead of randomly.
    
    
        SERVICE AND VERSION DETECTION
        -----------------------------
        -sV
            Detect services and their versions.
    
        --version-light
            Use fewer version-detection probes.
    
        --version-all
            Try all version-detection probes.
    
        --version-intensity 5
            Set version detection intensity from 0 to 9.
    
    
        OPERATING SYSTEM DETECTION
        --------------------------
        -O
            Attempt operating system detection.
    
        --osscan-limit
            Limit OS detection to promising targets.
    
        --osscan-guess
            Make more aggressive OS guesses.
    
    
        NMAP SCRIPTING ENGINE (NSE)
        ---------------------------
        -sC
            Run Nmap's default scripts.
    
        --script safe
            Run scripts classified as safe.
    
        --script discovery
            Run discovery-category scripts.
    
        --script-help <script-name>
            Display information about a script.
    
        --script <script-name>
            Run a selected Nmap script.
    
        NOTE:
            Some scripts may be intrusive or disruptive.
            Review script behaviour before using them.
    
    
        TIMING AND PERFORMANCE
        ----------------------
        -T0
            Paranoid timing template.
    
        -T1
            Sneaky timing template.
    
        -T2
            Polite timing template.
    
        -T3
            Normal timing template (default).
    
        -T4
            Aggressive timing template.
    
        -T5
            Insane timing template.
    
        --max-retries 2
            Limit retransmission attempts.
    
        --host-timeout 5m
            Stop scanning a host after five minutes.
    
        --min-rate 100
            Request a minimum packet sending rate.
    
        --max-rate 100
            Limit the packet sending rate.
    
    
        OUTPUT OPTIONS
        --------------
        -oN results.txt
            Save results in normal text format.
    
        -oX results.xml
            Save results in XML format.
    
        -oG results.gnmap
            Save results in grepable format.
    
        -oA results
            Save normal, XML and grepable output together.
    
        -v
            Increase output verbosity.
    
        -vv
            Increase verbosity further.
    
        --reason
            Show reasons for port states.
    
        --open
            Display only hosts with open or possibly open ports.
    
    
        ADDITIONAL OPTIONS
        ------------------
        -6
            Enable IPv6 scanning.
    
        -n
            Disable DNS resolution.
    
        -R
            Always perform DNS resolution.
    
        --traceroute
            Trace the network path to a target.
    
        --iflist
            Show local interfaces and routes.
    
        --packet-trace
            Display sent and received packets.
    
        --append-output
            Append results to existing output files.
    
        --resume <filename>
            Resume an interrupted supported scan.
    
    
        COMMON COMMAND EXAMPLES
        -----------------------
        nmap -sT 192.168.1.10
            TCP connect scan.
    
        nmap -sV 192.168.1.10
            Identify services and versions.
    
        nmap -sn 192.168.1.0/24
            Discover hosts on a local subnet.
    
        nmap -p 22,80,443 192.168.1.10
            Scan three specified ports.
    
        nmap -sT -sV --top-ports 100 192.168.1.10
            TCP connect scan with service detection.
    
        nmap -oX scan.xml 192.168.1.10
            Save scan results as XML.
    
    
        IMPORTANT
        ---------
        Only scan systems and networks that you own or
        have explicit permission to assess.
    
        Some scan types require administrator privileges.
    
        This is a reference to commonly used Nmap options,
        not an exhaustive list of every supported option.
    
        For the full command reference, run:
    
            nmap -h
    
        For the complete official documentation:
        https://nmap.org/book/man.html
        """
    #here is where the scan is initated once the scan button has been pressed
    def start_scan(self):
        target = self.target.get().strip()
        ports = self.ports.get().strip() or "1-500"         #ports are entered through input field and will set to a default "1-500" if they are invalid inputs
        arguments = self.arguments.get().strip() or "-sV"   #arguments are entered through input field and will set to a default "-sV" if they are invalid inputs

        if not target: #if no target is entered a warning will appear
            messagebox.showwarning("Missing Target", "Enter a target first.")
            return

        self.scan_button.configure(state="disabled")    #disables the scan button once it has been clicked
        self.scan_output.delete("1.0", "end")           #will clear the previous scan results
        self.ai_output.delete("1.0", "end")             #will clear the previous ai report
       
        self.scan_output.insert("end", "Scanning target...\n")              #will be displayed once the scan starts
        self.ai_output.insert("end", "Waiting for scan results...\n")       #will be displayed while the nmap scan is running
        self.update()   #will redraw the window before the blocking scans starts

        #here is where the scanning gets starts try,except,and finally are used to ensure that the app won't crash if an error occurs
        try:
            nm = nmaptesting.nmap_scanner(target, ports, arguments)     #the nmap values that the user entered are sent to the nmap program to scan and will be saved to the nm variable
            xml_data = nm.get_nmap_last_output()                        #xml_data will then set to the last scan results 

            if isinstance(xml_data, bytes):         #checks if the scanned results came back as bytes and then gets converted to a string
                xml_data = xml_data.decode('utf-8')
            if not xml_data:                        #if the value is empty then the error will be displayed and then except will be displayed
                raise RuntimeError("Nmap did not return XML output")

            self.ask_to_save_xml(xml_data)                                  #prompting to the user to save the xml file for finding validation
            self.scan_data = parse_xml(io.BytesIO(xml_data.encode("utf-8"))) #BytesIO will allow parse_xml read the XML straight from memory instead of having to create a temporary file
            
            self.show_scan_results(self.scan_data) #here we call the show_scan_results function to display the scanned results

            if self.scan_data: #will check if findings were extracted
                self.ai_output.insert("end","Analysing findings with AI...\n")      #displays the text to the user that the findings are being analysed
                self.update()       #will display the message before the AI_report is called as the program will be unusable during that time
                self.ai_report = ai_analyzer(self.scan_data) or "No report generated by AI." #findings are sent to the AI and the text will be used if nothing is returned
                self.show_ai_report(self.ai_report) #displays report in the "AI-generated tab"
            else:
                self.ai_output.insert("end","No findings were found from the scan.") #displayed to uuser if there was no nmap results to analyse

        except Exception as error: #if an error occurs it will display the error to the user
            messagebox.showerror("Scan or Analysis error", str(error))
        finally: #the scan button will be enabled whether if scan is a success or failure
            self.scan_button.configure(state="normal")
            

    def ask_to_save_xml(self, xml_data): #function used to prompt the user to save the scan reusults as a xml file
        if messagebox.askyesno("Save XML","Save the Nmap XML file?"): #prompts user if they want to save the xml file
            filename = filedialog.asksaveasfilename(title = "Save Nmap XML", defaultextension=".xml", filetypes=[("XML files","*.xml")], initialfile="scan.xml") #file saving dialog box appears, and the default extension will be .xml if not specified, xml files will only be displayed, scan.xml will be default name of file
            if filename: #checks if path was chosen and then writes the xml_data to the file
                try: #if it is correct the data is written
                    Path(filename).write_text(xml_data, encoding ="utf-8")
                except OSError as error: #if there is a error a save error will be displayed
                    messagebox.showerror("Save Error", str(error))
    
    def show_scan_results(self, findings):#calls the parsed findings created and displays it into the text box
        self.scan_output.delete("1.0", "end")#clears previous scan results from the output box

        if not findings:#checks whether findings contains data
            self.scan_output.insert("end", "No findings were extracted.")#inserts the text in the text box at the end
            return#stops python from continuing through the rest of the function

        self.scan_output.insert("end", "PARSED NMAP FINDINGS\n")
        self.scan_output.insert("end", "=" * 45 + "\n\n")

        for number, item in enumerate(findings, start=1): #creates a loop (loops through the variable findings) storing the number assigned to a finding with the finding itself, also using a counter to increase the number, e.g. (finding 1: port 22, finding 2: port 80, etc)
            self.scan_output.insert("end", f"FINDING {number}\n")
            self.scan_output.insert("end", "-" * 30 + "\n")
            self.scan_output.insert("end", f"Target:   {item.get('target') or 'Unknown'}\n")#retrieves the variable "target" for example and displays it, and if there isn't a value assigned to it the text "Unknown" gets displayed
            self.scan_output.insert("end", f"Port:     {item.get('port') or 'Unknown'}/{item.get('protocol') or 'Unknown'}\n")
            self.scan_output.insert("end", f"State:    {(item.get('state') or 'Unknown').upper()}\n")
            self.scan_output.insert("end", f"Service:  {item.get('service') or 'Unknown'}\n")
            self.scan_output.insert("end", f"Product:  {item.get('product') or 'Not identified'}\n")
            self.scan_output.insert("end", f"Version:  {item.get('version') or 'Not identified'}\n\n")

#Morgan
    def show_ai_report(self, ai_report): #displays the ai generated report into the text box
        self.ai_output.delete("1.0", "end")
        self.ai_output.insert("end", "AI-GENERATED SECURITY REPORT\n")
        self.ai_output.insert("end", "=" * 45 + "\n\n")
        self.ai_output.insert("end", ai_report)


if __name__ == "__main__":
    app = App()
    app.mainloop()
