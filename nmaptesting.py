#Resources used
#https://github.com/johanlundberg/python-nmap/blob/master/README.txt
#https://pypi.org/project/python-nmap/
import nmap

#the function will perform a nmap scan by using the imported nmap library, the GUI program will also call this function to perform the scan
def nmap_scanner(target, ports, arguments="-sV"): #the target,port,and argument will be passed from the GUI
    scanner = nmap.PortScanner() #here is where the nmap command is created
    scanner.scan(hosts=target, ports=ports, arguments=arguments) #here the scan will be initiated to the nmap that is installed on your device and will scan based off the provided arguments
    return scanner #returns the scanner variable to allow the GUI to access the scan results 
