/*---------------------------------------------------------
  Program     : 2FA Security Locker
  Device      : STM32F103C8T6
  Toolchain   : Keil uVision

  PIN CONNECTIONS:
  ---------------------------------------------------------
  KEYPAD:
    Rows     -> PA0-PA3
    Columns  -> PA4-PA7

  LCD (8-bit mode):
    Data     -> PB8-PB15
    RS       -> PB0
    EN       -> PB1
    RW       -> GND

  SWITCH (Active Low, internal pull-up):
    Switch   -> PA8  (press = LOW)

  BUZZER (Active High):
    Buzzer   -> PB2  (HIGH = ON)

  LOCK LEDs (Active Low, ALL ON PORT A):
    LED1     -> PA9
    LED2     -> PA10
    LED3     -> PA11
    LED4     -> PA12

  COMPLETE PIN MAP:
    PA0-PA3  -> Keypad Rows  (output)
    PA4-PA7  -> Keypad Cols  (input pull-up)
    PA8      -> Switch       (input pull-up)
    PA9-PA12 -> Lock LEDs    (output, active low)
    PB0      -> LCD RS       (output)
    PB1      -> LCD EN       (output)
    PB2      -> Buzzer       (output, active high)
    PB8-PB15 -> LCD Data     (output)
---------------------------------------------------------*/

#include <stm32f10x.h>

void delay_us(unsigned int);
void delay_ms(unsigned int);
void delay_s(unsigned int);

/* -- KEYPAD ------------------------------------------- */
#define ROW0  0
#define ROW1  1
#define ROW2  2
#define ROW3  3
#define COL0  4
#define COL1  5
#define COL2  6
#define COL3  7

uint8_t keypad_lut[4][4] = {
    {'1','2','3','A'},
    {'4','5','6','B'},
    {'7','8','9','C'},
    {'*','0','#','D'}
};

/* -- LCD ----------------------------------------------- */
#define LCD_RS  0   /* PB0 */
#define LCD_EN  1   /* PB1 */

#define LCD_CLEAR         0x01
#define LCD_8BIT_2LINE    0x38
#define LCD_DISP_OFF      0x08
#define LCD_DISP_ON_BLINK 0x0F
#define LCD_ENTRY_RIGHT   0x06

/* -- PIN DEFINITIONS ----------------------------------- */
#define SW_PIN      8    /* PA8  - Switch              */
#define BUZZER_PIN  2    /* PB2  - Buzzer (Active High)*/

/* Lock LEDs - ALL ON PORT A */
#define LOCK_LED1    9   /* PA9  */
#define LOCK_LED2   10   /* PA10 */
#define LOCK_LED3   11   /* PA11 */
#define LOCK_LED4   12   /* PA12 */

/* -- APPLICATION CONSTANTS ----------------------------- */
#define PASSWORD        "1234"
#define PASSWORD_LEN    4
#define OTP_LEN         4
#define MAX_ATTEMPTS    3
#define LOCKOUT_TIME    100
#define ACCESS_TIME     5
#define LED_DELAY_MS    500
#define BUZZER_SHORT_MS 500

/* -- FUNCTION PROTOTYPES ------------------------------- */
void GPIO_Init_All(void);

void     keypad_InitRows(void);
void     keypad_InitCols(void);
uint32_t keypad_ColScan(void);
uint8_t  keyscan(void);

void LCD_Init(void);
void LCD_Command(unsigned char);
void LCD_Char(unsigned char);
void LCD_String(unsigned char *);
void LCD_SetCursor(unsigned char, unsigned char);
void LCD_UInt(unsigned int);
void LCD_Clear(void);

void buzzer_On(void);
void buzzer_Off(void);
void buzzer_Beep(unsigned int ms);

void lock_AllOn(void);
void lock_AllOff(void);
void lock_SequentialOff(void);
void lock_SequentialOn(void);

unsigned int prng_Get(void);

uint8_t read_Keypad_Input(unsigned char *buf, uint8_t len, uint8_t echo);
uint8_t compare_String(const char *a, const char *b, uint8_t len);
void    generate_OTP(char *otp, uint8_t len);
void    display_OTP(char *otp, uint8_t len);
void    lockout_Countdown(unsigned int seconds);

/* -- GLOBAL VARIABLES ---------------------------------- */
volatile unsigned int tick_ms = 0;

/* -- SYSTICK HANDLER ----------------------------------- */
void SysTick_Handler(void)
{
    tick_ms++;
}

/* --------------------------------------------------------
   MAIN
   -------------------------------------------------------- */
int main(void)
{
    char    input[OTP_LEN + 1];
    char    otp[OTP_LEN + 1];
    uint8_t attempts = 0;

    SysTick_Config(72000);

    GPIO_Init_All();
    LCD_Init();
    lock_AllOn();

    while (1)
    {
        /* -- IDLE ---------------------------------------- */
        LCD_Clear();
        LCD_SetCursor(0, 0);
        LCD_String((unsigned char *)"PRESS SWITCH TO");
        LCD_SetCursor(1, 0);
        LCD_String((unsigned char *)"START");

        while ((GPIOA->IDR & (1 << SW_PIN)) != 0);
        delay_ms(20);
        while ((GPIOA->IDR & (1 << SW_PIN)) == 0);

        /* -- LEVEL 1 : PASSWORD -------------------------- */
        LCD_Clear();
        LCD_SetCursor(0, 0);
        LCD_String((unsigned char *)"ENTER PASSWORD:");
        LCD_SetCursor(1, 0);

        read_Keypad_Input((unsigned char *)input, PASSWORD_LEN, 0);

        if (!compare_String(input, PASSWORD, PASSWORD_LEN))
        {
            attempts++;
            LCD_Clear();
            LCD_SetCursor(0, 0);
            LCD_String((unsigned char *)"WRONG PASSWORD");
            buzzer_Beep(BUZZER_SHORT_MS);
            delay_ms(1500);

            if (attempts >= MAX_ATTEMPTS)
            {
                attempts = 0;
                lockout_Countdown(LOCKOUT_TIME);
            }
            continue;
        }

        attempts = 0;

        /* -- LEVEL 2 : OTP ------------------------------- */
        generate_OTP(otp, OTP_LEN);

        LCD_Clear();
        LCD_SetCursor(0, 0);
        LCD_String((unsigned char *)"YOUR OTP:");
        LCD_SetCursor(0, 9);
        display_OTP(otp, OTP_LEN);

        LCD_SetCursor(1, 0);
        LCD_String((unsigned char *)"ENTER OTP:");

        read_Keypad_Input((unsigned char *)input, OTP_LEN, 1);

        if (!compare_String(input, otp, OTP_LEN))
        {
            LCD_Clear();
            LCD_SetCursor(0, 0);
            LCD_String((unsigned char *)"WRONG OTP");
            buzzer_Beep(BUZZER_SHORT_MS);
            delay_ms(1500);
            continue;
        }

        /* -- ACCESS GRANTED ------------------------------ */
        LCD_Clear();
        LCD_SetCursor(0, 0);
        LCD_String((unsigned char *)"ACCESS GRANTED");
        LCD_SetCursor(1, 0);
        LCD_String((unsigned char *)"SECURITY LOCK");
        delay_ms(1000);

        LCD_Clear();
        LCD_SetCursor(0, 0);
        LCD_String((unsigned char *)"LOCK OPEN");

        lock_SequentialOff();
        delay_s(ACCESS_TIME);

        LCD_Clear();
        LCD_SetCursor(0, 0);
        LCD_String((unsigned char *)"LOCKING...");

        lock_SequentialOn();
    }
}

/* --------------------------------------------------------
   GPIO INIT
   -------------------------------------------------------- */
void GPIO_Init_All(void)
{
    /* GPIOA + GPIOB clocks only */
    RCC->APB2ENR |= (1<<2) | (1<<3);

    /*
    CRL controls pins 0-7  (each pin = 4 bits)
    CRH controls pins 8-15 (each pin = 4 bits)

    CRL bit positions:
    Pin 0 -> bits 3:0
    Pin 1 -> bits 7:4
    Pin 2 -> bits 11:8   <- PB2 BUZZER
    Pin 3 -> bits 15:12
    ...

    CRH bit positions:
    Pin 8  -> bits 3:0
    Pin 9  -> bits 7:4
    Pin 10 -> bits 11:8
    Pin 11 -> bits 15:12
    Pin 12 -> bits 19:16
    */

    /* -- PA8 : Switch - input pull-up ------------------- */
    GPIOA->CRH &= ~(0xF << 0);
    GPIOA->CRH |=  (0x8 << 0);
    GPIOA->ODR |=  (1 << SW_PIN);

    /* -- PA9 : Lock LED1 - output push-pull ------------- */
    GPIOA->CRH &= ~(0xF << 4);
    GPIOA->CRH |=  (0x2 << 4);
    GPIOA->BRR  =  (1 << LOCK_LED1);

    /* -- PA10 : Lock LED2 - output push-pull ------------ */
    GPIOA->CRH &= ~(0xF << 8);
    GPIOA->CRH |=  (0x2 << 8);
    GPIOA->BRR  =  (1 << LOCK_LED2);

    /* -- PA11 : Lock LED3 - output push-pull ------------ */
    GPIOA->CRH &= ~(0xF << 12);
    GPIOA->CRH |=  (0x2 << 12);
    GPIOA->BRR  =  (1 << LOCK_LED3);

    /* -- PA12 : Lock LED4 - output push-pull ------------ */
    GPIOA->CRH &= ~(0xF << 16);
    GPIOA->CRH |=  (0x2 << 16);
    GPIOA->BRR  =  (1 << LOCK_LED4);

    /* -- PB0 : LCD RS - output push-pull ---------------- */
    GPIOB->CRL &= ~(0xF << 0);
    GPIOB->CRL |=  (0x2 << 0);

    /* -- PB1 : LCD EN - output push-pull ---------------- */
    GPIOB->CRL &= ~(0xF << 4);
    GPIOB->CRL |=  (0x2 << 4);

    /*
    -- PB2 : Buzzer - output push-pull (NEW) -------------
    PB2 is in CRL
    Formula: 4 x pin = 4 x 2 = bit 8
    */
    GPIOB->CRL &= ~(0xF << 8);   /* clear PB2 bits 11:8 */
    GPIOB->CRL |=  (0x2 << 8);   /* output push-pull 2MHz */
    GPIOB->BRR  =  (1 << BUZZER_PIN); /* buzzer OFF at startup */

    /* -- PB8-PB15 : LCD Data bus ------------------------ */
    GPIOB->CRH = 0x22222222;
}

/* --------------------------------------------------------
   KEYPAD
   -------------------------------------------------------- */
void keypad_InitRows(void)
{
    GPIOA->CRL &= ~(0xFFFF);
    GPIOA->CRL |= (0x2<<0)|(0x2<<4)|(0x2<<8)|(0x2<<12);
    GPIOA->BRR  = (1<<ROW0)|(1<<ROW1)|(1<<ROW2)|(1<<ROW3);
}

void keypad_InitCols(void)
{
    GPIOA->CRL &= ~(0xFFFF0000);
    GPIOA->CRL |= (0x8<<16)|(0x8<<20)|(0x8<<24)|((unsigned)0x8<<28);
    GPIOA->ODR |= (1<<COL0)|(1<<COL1)|(1<<COL2)|(1<<COL3);
}

uint32_t keypad_ColScan(void)
{
    return ((GPIOA->IDR>>COL0)&1) &
           ((GPIOA->IDR>>COL1)&1) &
           ((GPIOA->IDR>>COL2)&1) &
           ((GPIOA->IDR>>COL3)&1);
}

uint8_t keyscan(void)
{
    unsigned char row = 0, col = 0;

    keypad_InitRows();
    keypad_InitCols();
    while (keypad_ColScan() == 1);

    GPIOA->BRR  = (1<<ROW0);
    GPIOA->BSRR = (1<<ROW1)|(1<<ROW2)|(1<<ROW3);
    if (keypad_ColScan()==0){ row=0; goto colcheck; }

    GPIOA->BRR  = (1<<ROW1);
    GPIOA->BSRR = (1<<ROW0)|(1<<ROW2)|(1<<ROW3);
    if (keypad_ColScan()==0){ row=1; goto colcheck; }

    GPIOA->BRR  = (1<<ROW2);
    GPIOA->BSRR = (1<<ROW0)|(1<<ROW1)|(1<<ROW3);
    if (keypad_ColScan()==0){ row=2; goto colcheck; }

    GPIOA->BRR  = (1<<ROW3);
    GPIOA->BSRR = (1<<ROW0)|(1<<ROW1)|(1<<ROW2);
    row = 3;

colcheck:
    if      (((GPIOA->IDR>>COL0)&1)==0) col=0;
    else if (((GPIOA->IDR>>COL1)&1)==0) col=1;
    else if (((GPIOA->IDR>>COL2)&1)==0) col=2;
    else                                  col=3;

    while (keypad_ColScan()==0);
    delay_ms(20);
    return keypad_lut[row][col];
}

/* --------------------------------------------------------
   LCD
   -------------------------------------------------------- */
void LCD_Command(unsigned char cmd)
{
    GPIOB->BRR   = (1<<LCD_RS);
    GPIOB->ODR  &= 0x00FF;
    GPIOB->ODR  |= (cmd<<8);
    GPIOB->BSRR  = (1<<LCD_EN);
    delay_us(2);
    GPIOB->BRR   = (1<<LCD_EN);
    delay_ms(2);
}

void LCD_Char(unsigned char data)
{
    GPIOB->BSRR  = (1<<LCD_RS);
    GPIOB->ODR  &= 0x00FF;
    GPIOB->ODR  |= (data<<8);
    GPIOB->BSRR  = (1<<LCD_EN);
    delay_us(2);
    GPIOB->BRR   = (1<<LCD_EN);
    delay_ms(2);
}

void LCD_String(unsigned char *str){ while (*str) LCD_Char(*str++); }

void LCD_Init(void)
{
    delay_ms(16);
    LCD_Command(0x30); delay_ms(6);
    LCD_Command(0x30); delay_ms(1);
    LCD_Command(0x30); delay_ms(1);
    LCD_Command(LCD_8BIT_2LINE);
    LCD_Command(LCD_DISP_OFF);
    LCD_Command(LCD_CLEAR);
    LCD_Command(LCD_ENTRY_RIGHT);
    LCD_Command(LCD_DISP_ON_BLINK);
}

void LCD_SetCursor(unsigned char row, unsigned char col)
{
    LCD_Command((row == 0) ? (0x80 + col) : (0xC0 + col));
}

void LCD_Clear(void){ LCD_Command(LCD_CLEAR); delay_ms(2); }

void LCD_UInt(unsigned int num)
{
    int8_t i = 0;
    unsigned char buf[10];
    if (num == 0) { LCD_Char('0'); return; }
    while (num > 0) { buf[i++] = (num % 10) + '0'; num /= 10; }
    for (--i; i >= 0; i--) LCD_Char(buf[i]);
}

/* --------------------------------------------------------
   BUZZER  (PB2 - Active High)
   -------------------------------------------------------- */
void buzzer_On(void)  { GPIOB->BSRR = (1 << BUZZER_PIN); } /* PB2 HIGH */
void buzzer_Off(void) { GPIOB->BRR  = (1 << BUZZER_PIN); } /* PB2 LOW  */

void buzzer_Beep(unsigned int ms)
{
    buzzer_On();
    delay_ms(ms);
    buzzer_Off();
}

/* --------------------------------------------------------
   LOCK LEDs  (GPIOA PA9-PA12, Active Low)
   -------------------------------------------------------- */
void lock_AllOn(void)
{
    GPIOA->BRR = (1<<LOCK_LED1)|(1<<LOCK_LED2)|
                 (1<<LOCK_LED3)|(1<<LOCK_LED4);
}

void lock_AllOff(void)
{
    GPIOA->BSRR = (1<<LOCK_LED1)|(1<<LOCK_LED2)|
                  (1<<LOCK_LED3)|(1<<LOCK_LED4);
}

void lock_SequentialOff(void)
{
    GPIOA->BSRR = (1<<LOCK_LED1); delay_ms(LED_DELAY_MS);
    GPIOA->BSRR = (1<<LOCK_LED2); delay_ms(LED_DELAY_MS);
    GPIOA->BSRR = (1<<LOCK_LED3); delay_ms(LED_DELAY_MS);
    GPIOA->BSRR = (1<<LOCK_LED4); delay_ms(LED_DELAY_MS);
}

void lock_SequentialOn(void)
{
    GPIOA->BRR = (1<<LOCK_LED1); delay_ms(LED_DELAY_MS);
    GPIOA->BRR = (1<<LOCK_LED2); delay_ms(LED_DELAY_MS);
    GPIOA->BRR = (1<<LOCK_LED3); delay_ms(LED_DELAY_MS);
    GPIOA->BRR = (1<<LOCK_LED4); delay_ms(LED_DELAY_MS);
}

/* --------------------------------------------------------
   PRNG
   -------------------------------------------------------- */
unsigned int prng_Get(void)
{
    static unsigned int seed = 0;
    if (seed == 0) seed = tick_ms + 1;
    seed = seed * 1664525u + 1013904223u;
    return seed;
}

/* --------------------------------------------------------
   GENERATE OTP
   -------------------------------------------------------- */
void generate_OTP(char *otp, uint8_t len)
{
    uint8_t i;
    for (i = 0; i < len; i++)
        otp[i] = '0' + (prng_Get() % 10);
    otp[len] = '\0';
}

void display_OTP(char *otp, uint8_t len)
{
    uint8_t i;
    for (i = 0; i < len; i++) LCD_Char(otp[i]);
}

/* --------------------------------------------------------
   READ KEYPAD INPUT
   -------------------------------------------------------- */
uint8_t read_Keypad_Input(unsigned char *buf, uint8_t len, uint8_t echo)
{
    uint8_t i, key;
    for (i = 0; i < len; )
    {
        key = keyscan();
        if (key >= '0' && key <= '9')
        {
            buf[i++] = key;
            LCD_Char(echo ? key : '*');
        }
    }
    buf[len] = '\0';
    return len;
}

/* --------------------------------------------------------
   COMPARE STRINGS
   -------------------------------------------------------- */
uint8_t compare_String(const char *a, const char *b, uint8_t len)
{
    uint8_t i;
    for (i = 0; i < len; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

/* --------------------------------------------------------
   LOCKOUT COUNTDOWN
   -------------------------------------------------------- */
void lockout_Countdown(unsigned int seconds)
{
    unsigned int t;
    buzzer_On();
    for (t = seconds; t > 0; t--)
    {
        LCD_Clear();
        LCD_SetCursor(0, 0);
        LCD_String((unsigned char *)"SYSTEM LOCKED");
        LCD_SetCursor(1, 0);
        LCD_String((unsigned char *)"LOCK TIME: ");
        LCD_UInt(t);
        delay_s(1);
    }
    buzzer_Off();
    delay_ms(300);
}

/* --------------------------------------------------------
   DELAY FUNCTIONS (72 MHz)
   -------------------------------------------------------- */
void delay_us(unsigned int d){ d*=12;       while(d--) __NOP(); }
void delay_ms(unsigned int d){ d*=12000;    while(d--) __NOP(); }
void delay_s (unsigned int d){ d*=12000000; while(d--) __NOP(); }
